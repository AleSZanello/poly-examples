#!/usr/bin/env python3
"""
Polymarket CTF Split/Merge/Redeem via Builder Relayer

Gas-free operations for Polymarket Conditional Token Framework (CTF) positions
using the Builder Relayer API on Polygon Mainnet.

Operations:
    - Split: Convert USDC into YES + NO outcome tokens
    - Merge: Convert YES + NO tokens back to USDC (before resolution)
    - Redeem: Claim USDC after market resolution

Technical Note:
    CLOB tokens require calling the CTF contract directly with
    parentCollectionId = bytes32(0). The NegRisk Adapter uses different
    internal token IDs and will fail with "subtraction overflow" errors.

Supported Wallets:
    - PROXY: Polymarket Proxy wallet (standard for website trading)
    - SAFE: Gnosis Safe wallet (Builder Relayer default)

Requirements:
    pip install -r requirements.txt

Environment Variables:
    POLYMARKET_PRIVATE_KEY  - Ethereum private key (0x prefixed)
    BUILDER_API_KEY         - Builder Relayer API key
    BUILDER_SECRET          - Builder Relayer secret
    BUILDER_PASSPHRASE      - Builder Relayer passphrase

Usage Examples:
    python test_split_merge_redeem.py --wallet proxy --check-only
    python test_split_merge_redeem.py --wallet proxy --split-only --amount 1
    python test_split_merge_redeem.py --wallet proxy --merge-only --amount 1 -c <CONDITION_ID>
    python test_split_merge_redeem.py --wallet proxy --redeem -c <CONDITION_ID>
    python test_split_merge_redeem.py --wallet proxy --dry-run --amount 1

Repository: https://github.com/AleSZanello/poly-examples
License: MIT
"""

import os
import sys
import json
import argparse
import asyncio
import time
import aiohttp
import requests
from pathlib import Path
from typing import Optional, Dict, Any, Tuple

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from dotenv import load_dotenv

# Load .env from project root
load_dotenv(project_root / ".env")

# =============================================================================
# Constants
# =============================================================================

# Polygon Mainnet Contract Addresses
CTF_ADDRESS = "0x4d97dcd97ec945f40cf65f87097ace5ea0476045"
USDC_ADDRESS = "0x2791bca1f2de4661ed88a30c99a7a9449aa84174"
POLYGON_RPC = "https://polygon-rpc.com"

# NegRisk Adapter - NOT USED for CLOB tokens!
# CLOB tokens use CTF contract directly with parent=0
# NegRisk Adapter is only for internal position tokens (different token IDs)
NEG_RISK_ADAPTER = "0xd91E80cF2E7be2e162c6513ceD06f1dD0dA35296"  # Kept for reference only

# Proxy Wallet Constants (Polygon Mainnet)
PROXY_FACTORY = "0xaB45c5A4B0c941a2F231C04C3f49182e1A254052"
RELAY_HUB = "0xD216153c06E857cD7f72665E0aF1d7D82172F494"
PROXY_INIT_CODE_HASH = "0xd21df8dc65880a8606f09fe0ce3df9b8869287ab0b058be05aa9e8af6330a00b"

# Fixed relay address (from qualiaenjoyer/polymarket-apis implementation)
# This is a whitelisted Polymarket relay that accepts builder transactions
FIXED_RELAY_ADDRESS = "0x7db63fe6d62eb73fb01f8009416f4c2bb4fbda6a"

# Default relayer URL
RELAYER_URL = "https://relayer-v2.polymarket.com"

# Minimal ABIs for view calls
ERC20_ABI = [
    {
        "name": "balanceOf",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"type": "uint256"}],
        "stateMutability": "view",
        "type": "function"
    },
    {
        "name": "allowance",
        "inputs": [
            {"name": "owner", "type": "address"},
            {"name": "spender", "type": "address"}
        ],
        "outputs": [{"type": "uint256"}],
        "stateMutability": "view",
        "type": "function"
    }
]

CTF_ABI = [
    {
        "name": "balanceOf",
        "inputs": [
            {"name": "owner", "type": "address"},
            {"name": "id", "type": "uint256"}
        ],
        "outputs": [{"type": "uint256"}],
        "stateMutability": "view",
        "type": "function"
    }
]

# Proxy wallet ABI for direct calls (from proxyWalletFactory)
PROXY_WALLET_ABI = [
    {
        "name": "proxy",
        "inputs": [
            {
                "name": "calls",
                "type": "tuple[]",
                "components": [
                    {"name": "typeCode", "type": "uint8"},
                    {"name": "to", "type": "address"},
                    {"name": "value", "type": "uint256"},
                    {"name": "data", "type": "bytes"}
                ]
            }
        ],
        "outputs": [{"name": "returnValues", "type": "bytes[]"}],
        "stateMutability": "payable",
        "type": "function"
    }
]


def mask(value: str, show_chars: int = 6) -> str:
    """Mask sensitive values for display."""
    if not value:
        return "NOT SET"
    if len(value) <= show_chars * 2:
        return value
    return f"{value[:show_chars]}...{value[-show_chars:]}"


# =============================================================================
# Wallet Derivation
# =============================================================================

def derive_proxy_wallet(eoa_address: str) -> str:
    """Derive Polymarket Proxy wallet address from EOA using CREATE2."""
    from web3 import Web3

    # salt = keccak256(abi.encodePacked(address))
    salt = Web3.keccak(bytes.fromhex(eoa_address[2:].lower().zfill(40)))

    # CREATE2 address = keccak256(0xff ++ factory ++ salt ++ initCodeHash)[12:]
    create2_input = (
        bytes.fromhex('ff') +
        bytes.fromhex(PROXY_FACTORY[2:]) +
        salt +
        bytes.fromhex(PROXY_INIT_CODE_HASH[2:])
    )
    derived = '0x' + Web3.keccak(create2_input).hex()[24:]

    return Web3.to_checksum_address(derived)


# =============================================================================
# Relayer Client Setup (SAFE wallet - existing implementation)
# =============================================================================

def setup_relayer_client():
    """Initialize Builder Relayer client for SAFE wallet."""
    api_key = os.getenv('BUILDER_API_KEY')
    secret = os.getenv('BUILDER_SECRET')
    passphrase = os.getenv('BUILDER_PASSPHRASE')
    private_key = os.getenv('POLYMARKET_PRIVATE_KEY')
    relayer_url = os.getenv('RELAYER_URL', RELAYER_URL)

    missing = []
    if not api_key: missing.append("BUILDER_API_KEY")
    if not secret: missing.append("BUILDER_SECRET")
    if not passphrase: missing.append("BUILDER_PASSPHRASE")
    if not private_key: missing.append("POLYMARKET_PRIVATE_KEY")

    if missing:
        print(f"   Missing credentials: {', '.join(missing)}")
        return None

    try:
        from py_builder_signing_sdk.config import BuilderConfig
        from py_builder_signing_sdk.sdk_types import BuilderApiKeyCreds
        from py_builder_relayer_client.client import RelayClient

        creds = BuilderApiKeyCreds(
            key=api_key,
            secret=secret,
            passphrase=passphrase
        )
        builder_config = BuilderConfig(local_builder_creds=creds)

        client = RelayClient(
            relayer_url=relayer_url,
            chain_id=137,
            private_key=private_key,
            builder_config=builder_config
        )

        return client

    except ImportError as e:
        print(f"   Import failed: {e}")
        print("   Install: pip install py-builder-relayer-client py-builder-signing-sdk")
        return None
    except Exception as e:
        print(f"   Relayer init failed: {e}")
        return None


# =============================================================================
# PROXY Wallet Relayer Client
# =============================================================================

class ProxyRelayerClient:
    """
    Custom relayer client for PROXY wallet transactions.

    The Python py-builder-relayer-client only supports SAFE wallets.
    This class implements PROXY wallet support using the same relayer API.
    """

    def __init__(self, private_key: str, builder_config):
        from eth_account import Account
        from web3 import Web3

        self.private_key = private_key
        self.account = Account.from_key(private_key)
        self.eoa_address = self.account.address
        self.proxy_address = derive_proxy_wallet(self.eoa_address)
        self.builder_config = builder_config
        self.relayer_url = os.getenv('RELAYER_URL', RELAYER_URL)
        self.w3 = Web3(Web3.HTTPProvider(POLYGON_RPC))

    def get_relay_payload(self) -> Dict:
        """Get relay payload (nonce) for PROXY transactions."""
        url = f"{self.relayer_url}/relay-payload?address={self.eoa_address}&type=PROXY"
        headers = self._get_builder_headers("GET", "/relay-payload", None)

        resp = requests.get(url, headers=headers)
        if resp.status_code == 200:
            data = resp.json()
            # Use the fixed relay address from qualiaenjoyer implementation
            # The nonce comes from the API, but relay address must be the whitelisted one
            return {
                'nonce': data.get('nonce', '0'),
                'relay': FIXED_RELAY_ADDRESS  # Use fixed whitelisted relay
            }
        else:
            print(f"   Relay payload request failed: {resp.status_code} - {resp.text}")
            return {'nonce': '0', 'relay': FIXED_RELAY_ADDRESS}

    def _get_builder_headers(self, method: str, path: str, body: Optional[str]) -> Dict:
        """Generate builder authentication headers."""
        headers = self.builder_config.generate_builder_headers(method, path, body)
        return headers.to_dict() if headers else {}

    def _create_relay_signature(self, to: str, data: str, nonce: int, gas_price: str, gas_limit: str, relay_address: str) -> str:
        """
        Create relay signature for PROXY transaction.

        The signature format is: keccak256("rlx:" + from + to + data + txFee + gasPrice + gasLimit + nonce + relayHub + relay)
        Then signed with EIP-191 personal sign (encode_defunct).

        Based on qualiaenjoyer/polymarket-apis implementation.
        """
        from web3 import Web3
        from eth_account.messages import encode_defunct

        # Relayer fee is always 0 for builder relayer
        tx_fee = "0"

        # Build the struct hash using exact format from qualiaenjoyer implementation
        prefix = b"rlx:"

        # Encode each field as bytes (matching create_proxy_struct)
        from_bytes = bytes.fromhex(self.eoa_address[2:])
        to_bytes = bytes.fromhex(to[2:])
        data_bytes = bytes.fromhex(data[2:] if data.startswith('0x') else data)
        tx_fee_bytes = int(tx_fee).to_bytes(32, byteorder='big')
        gas_price_bytes = int(gas_price).to_bytes(32, byteorder='big')
        gas_limit_bytes = int(gas_limit).to_bytes(32, byteorder='big')
        nonce_bytes = int(nonce).to_bytes(32, byteorder='big')
        relay_hub_bytes = bytes.fromhex(RELAY_HUB[2:])
        relay_bytes = bytes.fromhex(relay_address[2:])

        # Concatenate all fields
        struct = (
            prefix +
            from_bytes +
            to_bytes +
            data_bytes +
            tx_fee_bytes +
            gas_price_bytes +
            gas_limit_bytes +
            nonce_bytes +
            relay_hub_bytes +
            relay_bytes
        )

        # Hash the struct and convert to hex string
        struct_hash = "0x" + Web3.keccak(struct).hex()

        # Sign with EIP-191 personal sign (encode_defunct with hexstr)
        signed = self.account.sign_message(encode_defunct(hexstr=struct_hash))

        return signed.signature.hex()

    def execute(self, to: str, data: str, metadata: str = "", dry_run: bool = False) -> Optional[Dict]:
        """
        Execute a transaction via the PROXY relayer.

        Args:
            to: Target contract address
            data: Encoded function call data
            metadata: Optional transaction description
            dry_run: If True, simulate without executing

        Returns:
            Transaction result dict or None
        """
        from web3 import Web3

        # Get relay payload (nonce + relay address)
        relay_payload = self.get_relay_payload()
        nonce = relay_payload['nonce']
        relay_address = relay_payload['relay']
        print(f"   Nonce: {nonce}")
        print(f"   Relay: {relay_address[:20]}...")

        # Build the proxy call data
        # The proxy() function wraps calls in a ProxyCall struct
        # struct ProxyCall { uint256 typeCode; address to; uint256 value; bytes data; }
        # typeCode: 1 = CALL, 2 = DELEGATECALL

        proxy_call = (
            1,  # typeCode = CALL
            Web3.to_checksum_address(to),
            0,  # value
            bytes.fromhex(data[2:]) if data.startswith('0x') else bytes.fromhex(data)
        )

        # Encode the proxy() function call
        proxy_contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(self.proxy_address),
            abi=PROXY_WALLET_ABI
        )

        proxy_data = proxy_contract.encode_abi("proxy", [[proxy_call]])

        # For Builder Relayer, gasPrice is 0 (gas-free)
        gas_price = "0"

        # Estimate gas with 1.3x multiplier + 100k buffer (like qualiaenjoyer)
        try:
            estimated_gas = self.w3.eth.estimate_gas({
                'from': self.proxy_address,
                'to': Web3.to_checksum_address(to),
                'data': data
            })
            gas_limit = str(int(estimated_gas * 1.3) + 100000)
            print(f"   Estimated gas: {estimated_gas} -> {gas_limit}")
        except Exception as e:
            gas_limit = "3000000"  # Default if estimation fails
            print(f"   Gas estimation failed ({e}), using default: {gas_limit}")

        print(f"   Gas-free via Builder Relayer")

        # Create signature with relay address from payload
        signature = self._create_relay_signature(
            PROXY_FACTORY,  # to is the factory for relayed txs
            proxy_data,
            int(nonce),
            gas_price,
            gas_limit,
            relay_address
        )

        if dry_run:
            print(f"   [DRY RUN] Would submit PROXY transaction")
            print(f"   Proxy wallet: {self.proxy_address}")
            print(f"   Target: {to}")
            print(f"   Data length: {len(data)} chars")
            return {"state": "DRY_RUN", "transactionHash": "DRY_RUN_SIMULATED"}

        # Build transaction request
        tx_request = {
            "type": "PROXY",
            "from": self.eoa_address,
            "to": PROXY_FACTORY,
            "proxyWallet": self.proxy_address,
            "data": proxy_data,
            "nonce": str(nonce),
            "signature": "0x" + signature if not signature.startswith("0x") else signature,
            "signatureParams": {
                "gasPrice": gas_price,
                "gasLimit": gas_limit,
                "relayerFee": "0",
                "relayHub": RELAY_HUB,
                "relay": relay_address
            },
            "metadata": metadata
        }

        print(f"   Submitting to relayer...")

        # Submit transaction to /submit endpoint
        url = f"{self.relayer_url}/submit"
        headers = self._get_builder_headers("POST", "/submit", str(tx_request))
        headers["Content-Type"] = "application/json"

        resp = requests.post(url, json=tx_request, headers=headers)

        if resp.status_code == 200:
            result = resp.json()
            tx_id = result.get('transactionID')
            print(f"   Transaction ID: {tx_id}")

            # Poll for completion
            return self._wait_for_transaction(tx_id)
        else:
            print(f"   Submit failed: {resp.status_code} - {resp.text}")
            return None

    def _wait_for_transaction(self, tx_id: str, max_polls: int = 30) -> Optional[Dict]:
        """Poll for transaction completion."""
        print(f"   Waiting for confirmation...")

        for i in range(max_polls):
            url = f"{self.relayer_url}/transaction?id={tx_id}"
            headers = self._get_builder_headers("GET", "/transaction", None)

            resp = requests.get(url, headers=headers)
            if resp.status_code == 200:
                txns = resp.json()
                if txns and len(txns) > 0:
                    txn = txns[0]
                    state = txn.get('state')

                    if state in ('STATE_MINED', 'STATE_CONFIRMED'):
                        tx_hash = txn.get('transactionHash')
                        print(f"   TX Hash: {tx_hash}")
                        print(f"   View: https://polygonscan.com/tx/{tx_hash}")
                        return txn
                    elif state in ('STATE_FAILED', 'STATE_INVALID'):
                        print(f"   Transaction failed! State: {state}")
                        print(f"   Full response: {txn}")
                        return txn

            time.sleep(2)

        print(f"   Transaction polling timed out")
        return None


def setup_proxy_relayer_client():
    """Initialize PROXY relayer client."""
    api_key = os.getenv('BUILDER_API_KEY')
    secret = os.getenv('BUILDER_SECRET')
    passphrase = os.getenv('BUILDER_PASSPHRASE')
    private_key = os.getenv('POLYMARKET_PRIVATE_KEY')

    missing = []
    if not api_key: missing.append("BUILDER_API_KEY")
    if not secret: missing.append("BUILDER_SECRET")
    if not passphrase: missing.append("BUILDER_PASSPHRASE")
    if not private_key: missing.append("POLYMARKET_PRIVATE_KEY")

    if missing:
        print(f"   Missing credentials: {', '.join(missing)}")
        return None

    try:
        from py_builder_signing_sdk.config import BuilderConfig
        from py_builder_signing_sdk.sdk_types import BuilderApiKeyCreds

        creds = BuilderApiKeyCreds(
            key=api_key,
            secret=secret,
            passphrase=passphrase
        )
        builder_config = BuilderConfig(local_builder_creds=creds)

        client = ProxyRelayerClient(
            private_key=private_key,
            builder_config=builder_config
        )

        return client

    except ImportError as e:
        print(f"   Import failed: {e}")
        return None
    except Exception as e:
        print(f"   PROXY client init failed: {e}")
        import traceback
        traceback.print_exc()
        return None


# =============================================================================
# Market Discovery
# =============================================================================

async def get_active_market(asset: str = "BTC") -> Optional[Dict]:
    """
    Find the currently active 15-minute market for the given asset.

    Returns:
        Dict with condition_id, yes_token_id, no_token_id, slug, etc.
    """
    # Calculate current 15-minute window
    current_time = int(time.time())
    window_timestamp = (current_time // 900) * 900

    # Try current window first, then next window
    for offset in [0, 900]:
        ts = window_timestamp + offset
        slug = f"{asset.lower()}-updown-15m-{ts}"
        url = f"https://gamma-api.polymarket.com/events/slug/{slug}"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=10) as resp:
                    if resp.status != 200:
                        continue

                    data = await resp.json()
                    markets = data.get('markets', [])
                    if not markets:
                        continue

                    market = markets[0]

                    # Parse token IDs
                    token_ids_str = market.get('clobTokenIds', '[]')
                    try:
                        token_ids = json.loads(token_ids_str)
                    except:
                        token_ids = []

                    if len(token_ids) < 2:
                        continue

                    # Check if market is accepting orders
                    accepting = market.get('acceptingOrders', False)
                    closed = market.get('closed', False)

                    return {
                        'condition_id': market.get('conditionId'),
                        'yes_token_id': token_ids[0],
                        'no_token_id': token_ids[1],
                        'slug': slug,
                        'question': market.get('question', ''),
                        'accepting_orders': accepting,
                        'closed': closed,
                        'window_timestamp': ts,
                        'resolved': market.get('umaResolutionStatus') == 'resolved'
                    }

        except Exception as e:
            print(f"   Error fetching market {slug}: {e}")
            continue

    return None


async def get_market_by_condition_id(condition_id: str) -> Optional[Dict]:
    """
    Fetch market info by condition ID.

    NOTE: The Gamma API /markets/{id} endpoint does NOT work with condition IDs!
    We need to search active markets or use alternative lookup methods.

    Reliable approaches:
    1. Search recent BTC 15m markets by slug pattern
    2. Use CLOB /book endpoint if we have token_id
    3. Search all markets (expensive but works)
    """
    # Normalize condition ID
    if not condition_id.startswith('0x'):
        condition_id = '0x' + condition_id
    condition_id = condition_id.lower()

    try:
        async with aiohttp.ClientSession() as session:
            # Approach 1: Search recent 15m markets (most efficient for our use case)
            # Try recent timestamps (last few hours of 15-min windows)
            current_ts = int(time.time())
            window_start = (current_ts // 900) * 900

            for offset in range(0, 48):  # Check last 12 hours of windows
                ts = window_start - (offset * 900)
                slug = f"btc-updown-15m-{ts}"
                url = f"https://gamma-api.polymarket.com/events/slug/{slug}"

                async with session.get(url, timeout=5) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        markets = data.get('markets', [])
                        if markets:
                            market = markets[0]
                            market_cond = market.get('conditionId', '').lower()
                            if market_cond == condition_id:
                                token_ids_str = market.get('clobTokenIds', '[]')
                                try:
                                    token_ids = json.loads(token_ids_str) if isinstance(token_ids_str, str) else token_ids_str
                                except:
                                    token_ids = []

                                return {
                                    'condition_id': market.get('conditionId'),
                                    'yes_token_id': token_ids[0] if len(token_ids) > 0 else None,
                                    'no_token_id': token_ids[1] if len(token_ids) > 1 else None,
                                    'slug': market.get('slug') or slug,
                                    'question': market.get('question', ''),
                                    'closed': market.get('closed', False),
                                    'resolved': market.get('umaResolutionStatus') == 'resolved'
                                }

            # Approach 2: If not found in 15m markets, search broader
            print(f"   Searching broader market list for condition ID...")
            url = "https://gamma-api.polymarket.com/markets?closed=false&limit=500"
            async with session.get(url, timeout=30) as resp:
                if resp.status == 200:
                    markets = await resp.json()
                    for market in markets:
                        market_cond = market.get('conditionId', '').lower()
                        if market_cond == condition_id:
                            token_ids_str = market.get('clobTokenIds', '[]')
                            try:
                                token_ids = json.loads(token_ids_str) if isinstance(token_ids_str, str) else token_ids_str
                            except:
                                token_ids = []

                            return {
                                'condition_id': market.get('conditionId'),
                                'yes_token_id': token_ids[0] if len(token_ids) > 0 else None,
                                'no_token_id': token_ids[1] if len(token_ids) > 1 else None,
                                'slug': market.get('slug'),
                                'question': market.get('question', ''),
                                'closed': market.get('closed', False),
                                'resolved': market.get('umaResolutionStatus') == 'resolved'
                            }

            return None

    except Exception as e:
        print(f"   Error fetching market: {e}")
        return None


async def get_market_by_token_id(token_id: str) -> Optional[Dict]:
    """
    Fetch market info by CLOB token ID (most reliable method!).

    This is the BEST way to look up market info because:
    1. Gamma API /markets?clob_token_ids= works reliably
    2. CLOB /book endpoint also returns condition_id as 'market'
    """
    try:
        async with aiohttp.ClientSession() as session:
            # Use Gamma API - most complete data
            url = f"https://gamma-api.polymarket.com/markets?clob_token_ids={token_id}"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    markets = await resp.json()
                    if markets:
                        market = markets[0]
                        token_ids_str = market.get('clobTokenIds', '[]')
                        try:
                            token_ids = json.loads(token_ids_str) if isinstance(token_ids_str, str) else token_ids_str
                        except:
                            token_ids = []

                        return {
                            'condition_id': market.get('conditionId'),
                            'yes_token_id': token_ids[0] if len(token_ids) > 0 else None,
                            'no_token_id': token_ids[1] if len(token_ids) > 1 else None,
                            'slug': market.get('slug'),
                            'question': market.get('question', ''),
                            'closed': market.get('closed', False),
                            'resolved': market.get('umaResolutionStatus') == 'resolved'
                        }

            # Fallback: CLOB book endpoint (returns condition_id as 'market')
            url = f"https://clob.polymarket.com/book?token_id={token_id}"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        'condition_id': data.get('market'),  # CLOB calls it 'market'
                        'yes_token_id': token_id if data.get('asset_id') == token_id else None,
                        'no_token_id': None,
                        'slug': None,
                        'question': '',
                        'closed': False,
                        'resolved': False
                    }

            return None
    except Exception as e:
        print(f"   Error fetching market by token: {e}")
        return None


# =============================================================================
# Balance Checking (View Calls - No Gas)
# =============================================================================

def get_web3():
    """Get Web3 instance."""
    from web3 import Web3
    return Web3(Web3.HTTPProvider(POLYGON_RPC))


def check_usdc_balance(w3, address: str) -> float:
    """Check USDC balance for address."""
    from web3 import Web3
    usdc = w3.eth.contract(
        address=Web3.to_checksum_address(USDC_ADDRESS),
        abi=ERC20_ABI
    )
    balance = usdc.functions.balanceOf(Web3.to_checksum_address(address)).call()
    return balance / 1e6  # USDC has 6 decimals


def check_usdc_allowance(w3, owner: str, spender: str) -> float:
    """Check USDC allowance for spender."""
    from web3 import Web3
    usdc = w3.eth.contract(
        address=Web3.to_checksum_address(USDC_ADDRESS),
        abi=ERC20_ABI
    )
    allowance = usdc.functions.allowance(
        Web3.to_checksum_address(owner),
        Web3.to_checksum_address(spender)
    ).call()
    return allowance / 1e6


def check_token_balances(w3, address: str, yes_token_id: str, no_token_id: str) -> Tuple[float, float]:
    """Check YES and NO token balances."""
    from web3 import Web3
    ctf = w3.eth.contract(
        address=Web3.to_checksum_address(CTF_ADDRESS),
        abi=CTF_ABI
    )

    yes_bal = ctf.functions.balanceOf(
        Web3.to_checksum_address(address),
        int(yes_token_id)
    ).call()

    no_bal = ctf.functions.balanceOf(
        Web3.to_checksum_address(address),
        int(no_token_id)
    ).call()

    return yes_bal / 1e6, no_bal / 1e6


# =============================================================================
# CTF Operations - Build Call Data
# =============================================================================

def build_approve_data(spender: str, amount: int) -> str:
    """Build USDC approve() call data."""
    from web3 import Web3
    from eth_abi import encode

    selector = Web3.keccak(text="approve(address,uint256)")[:4]
    params = encode(['address', 'uint256'], [Web3.to_checksum_address(spender), amount])
    return "0x" + (selector + params).hex()


def build_split_data(condition_id: str, amount: int) -> str:
    """
    Build CTF splitPosition() call data for CLOB tokens.

    IMPORTANT: Target CTF contract directly (not NegRisk Adapter)!
    Uses parentCollectionId = bytes32(0) to get CLOB token IDs.

    Function: splitPosition(address, bytes32, bytes32, uint256[], uint256)
    Target: CTF_ADDRESS (0x4d97dcd97ec945f40cf65f87097ace5ea0476045)
    """
    from web3 import Web3
    from eth_abi import encode

    # Clean condition ID
    if condition_id.startswith('0x'):
        condition_id_bytes = bytes.fromhex(condition_id[2:])
    else:
        condition_id_bytes = bytes.fromhex(condition_id)
    condition_id_bytes = condition_id_bytes.rjust(32, b'\x00')

    selector = Web3.keccak(text="splitPosition(address,bytes32,bytes32,uint256[],uint256)")[:4]
    params = encode(
        ['address', 'bytes32', 'bytes32', 'uint256[]', 'uint256'],
        [
            Web3.to_checksum_address(USDC_ADDRESS),  # collateralToken
            bytes(32),  # parentCollectionId = 0 (KEY for CLOB tokens!)
            condition_id_bytes,  # conditionId
            [1, 2],  # partition: YES (1) and NO (2)
            amount  # amount in 6 decimals
        ]
    )
    return "0x" + (selector + params).hex()


def build_merge_data(condition_id: str, amount: int) -> str:
    """
    Build CTF mergePositions() call data for CLOB tokens.

    IMPORTANT: Target CTF contract directly (not NegRisk Adapter)!
    Uses parentCollectionId = bytes32(0) to match CLOB token IDs.

    Function: mergePositions(address, bytes32, bytes32, uint256[], uint256)
    Target: CTF_ADDRESS (0x4d97dcd97ec945f40cf65f87097ace5ea0476045)

    Tested: TX 0x32fda945aef9743d346c5ecd1511b3308fb9e145dbbfe8db000c38ce556698a5
    """
    from web3 import Web3
    from eth_abi import encode

    # Clean condition ID
    if condition_id.startswith('0x'):
        condition_id_bytes = bytes.fromhex(condition_id[2:])
    else:
        condition_id_bytes = bytes.fromhex(condition_id)
    condition_id_bytes = condition_id_bytes.rjust(32, b'\x00')

    selector = Web3.keccak(text="mergePositions(address,bytes32,bytes32,uint256[],uint256)")[:4]
    params = encode(
        ['address', 'bytes32', 'bytes32', 'uint256[]', 'uint256'],
        [
            Web3.to_checksum_address(USDC_ADDRESS),  # collateralToken
            bytes(32),  # parentCollectionId = 0 (KEY for CLOB tokens!)
            condition_id_bytes,  # conditionId
            [1, 2],  # partition: YES (1) and NO (2)
            amount  # amount in 6 decimals
        ]
    )
    return "0x" + (selector + params).hex()


def build_redeem_data(condition_id: str, index_sets: list = None) -> str:
    """
    Build CTF redeemPositions() call data for CLOB tokens.

    IMPORTANT: Target CTF contract directly (not NegRisk Adapter)!
    Uses parentCollectionId = bytes32(0) to match CLOB token IDs.

    Function: redeemPositions(address, bytes32, bytes32, uint256[])
    Target: CTF_ADDRESS (0x4d97dcd97ec945f40cf65f87097ace5ea0476045)

    Args:
        condition_id: The market condition ID
        index_sets: Outcome index sets to redeem, default [1, 2] for YES and NO
    """
    from web3 import Web3
    from eth_abi import encode

    if index_sets is None:
        index_sets = [1, 2]  # Default: redeem both YES (1) and NO (2)

    # Clean condition ID
    if condition_id.startswith('0x'):
        condition_id_bytes = bytes.fromhex(condition_id[2:])
    else:
        condition_id_bytes = bytes.fromhex(condition_id)
    condition_id_bytes = condition_id_bytes.rjust(32, b'\x00')

    # CTF signature: redeemPositions(address, bytes32, bytes32, uint256[])
    selector = Web3.keccak(text="redeemPositions(address,bytes32,bytes32,uint256[])")[:4]
    params = encode(
        ['address', 'bytes32', 'bytes32', 'uint256[]'],
        [
            Web3.to_checksum_address(USDC_ADDRESS),  # collateralToken
            bytes(32),  # parentCollectionId = 0 (KEY for CLOB tokens!)
            condition_id_bytes,  # conditionId
            index_sets  # indexSets: [1, 2] for YES and NO
        ]
    )
    return "0x" + (selector + params).hex()


# =============================================================================
# CTF Operations via SAFE Wallet (existing implementation)
# =============================================================================

def execute_via_safe(client, to: str, data: str, metadata: str, dry_run: bool = False) -> Optional[str]:
    """Execute transaction via SAFE wallet relayer."""
    from web3 import Web3
    from py_builder_relayer_client.models import SafeTransaction, OperationType

    if dry_run:
        print(f"   [DRY RUN] Would submit SAFE transaction")
        print(f"   Target: {to}")
        print(f"   Data length: {len(data)} chars")
        return "DRY_RUN_SIMULATED"

    safe_txn = SafeTransaction(
        to=Web3.to_checksum_address(to),
        operation=OperationType.Call,
        data=data,
        value="0"
    )

    try:
        response = client.execute([safe_txn], metadata=metadata)
        print(f"   Transaction ID: {response.transaction_id}")
        print(f"   Waiting for confirmation...")

        result = response.wait()

        if result and result.get('state') in ('STATE_MINED', 'STATE_CONFIRMED'):
            tx_hash = result.get('transactionHash', 'UNKNOWN')
            print(f"   TX Hash: {tx_hash}")
            print(f"   View: https://polygonscan.com/tx/{tx_hash}")
            return tx_hash
        else:
            state = result.get('state', 'UNKNOWN') if result else 'NO_RESULT'
            print(f"   Failed - State: {state}")
            return None

    except Exception as e:
        print(f"   Error: {e}")
        import traceback
        traceback.print_exc()
        return None


# =============================================================================
# Main Execution
# =============================================================================

async def main():
    parser = argparse.ArgumentParser(
        description="Test CTF Split/Merge/Redeem via Builder Relayer (Gas-Free)"
    )
    parser.add_argument(
        "--dry-run", "-d",
        action="store_true",
        help="Simulate all operations without executing"
    )
    parser.add_argument(
        "--amount", "-a",
        type=float,
        default=2.0,
        help="Amount of USDC to test with (default: 2.0)"
    )
    parser.add_argument(
        "--wallet", "-w",
        choices=["safe", "proxy"],
        default="safe",
        help="Wallet type: 'safe' (Gnosis Safe) or 'proxy' (Polymarket Proxy)"
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only check balances, no operations"
    )
    parser.add_argument(
        "--split-only",
        action="store_true",
        help="Only perform split (no merge)"
    )
    parser.add_argument(
        "--merge-only",
        action="store_true",
        help="Only perform merge (requires existing positions, use with --condition-id)"
    )
    parser.add_argument(
        "--redeem",
        action="store_true",
        help="Redeem positions after resolution (requires --condition-id)"
    )
    parser.add_argument(
        "--condition-id", "-c",
        help="Condition ID for redemption"
    )
    parser.add_argument(
        "--asset",
        default="BTC",
        help="Asset to trade (default: BTC)"
    )

    args = parser.parse_args()

    amount_raw = int(args.amount * 1e6)  # Convert to 6 decimals
    use_proxy = args.wallet.lower() == "proxy"

    print("=" * 70)
    print("POLYMARKET CTF SPLIT/MERGE/REDEEM TEST")
    print("=" * 70)
    print(f"Wallet Type: {'PROXY (Polymarket)' if use_proxy else 'SAFE (Gnosis)'}")

    if args.dry_run:
        print("\n*** DRY RUN MODE - No transactions will be executed ***")

    # ==========================================================================
    # Step 1: Setup Relayer
    # ==========================================================================
    print("\n[1] Setting up Builder Relayer...")

    if use_proxy:
        client = setup_proxy_relayer_client()
        if client:
            eoa_address = client.eoa_address
            wallet_address = client.proxy_address
            print(f"   PROXY client initialized")
    else:
        client = setup_relayer_client()
        if client:
            eoa_address = client.signer.address()
            wallet_address = client.get_expected_safe()
            is_deployed = client.get_deployed(wallet_address)
            print(f"   SAFE client initialized")
            print(f"   Safe Deployed: {'Yes' if is_deployed else 'No'}")

    if not client:
        print("   FAILED: Could not initialize relayer client")
        sys.exit(1)

    print(f"\n   EOA (Signer):    {eoa_address}")
    print(f"   Wallet Address:  {wallet_address}")

    # ==========================================================================
    # Step 2: Find Active Market
    # ==========================================================================
    print("\n[2] Finding active market...")

    if args.condition_id:
        market = await get_market_by_condition_id(args.condition_id)
        if not market:
            print(f"   Could not find market for condition ID: {args.condition_id}")
            sys.exit(1)
    else:
        market = await get_active_market(args.asset)
        if not market:
            print(f"   No active {args.asset} market found!")
            print("   Try running during an active 15-minute window")
            sys.exit(1)

    condition_id = market['condition_id']
    yes_token_id = market['yes_token_id']
    no_token_id = market['no_token_id']

    print(f"   Slug: {market.get('slug', 'N/A')}")
    print(f"   Question: {market.get('question', 'N/A')[:60]}...")
    print(f"   Condition ID: {condition_id}")
    print(f"   YES Token: {yes_token_id[:30]}..." if yes_token_id else "   YES Token: None")
    print(f"   NO Token:  {no_token_id[:30]}..." if no_token_id else "   NO Token: None")
    print(f"   Closed: {market.get('closed', 'N/A')}")
    print(f"   Resolved: {market.get('resolved', 'N/A')}")

    # ==========================================================================
    # Step 3: Check Balances
    # ==========================================================================
    print("\n[3] Checking balances...")

    w3 = get_web3()

    # Also show Safe balance for comparison
    if use_proxy:
        safe_address = derive_proxy_wallet(eoa_address)
        # Safe address is different derivation - get it from standard client
        try:
            temp_client = setup_relayer_client()
            if temp_client:
                safe_address = temp_client.get_expected_safe()
                safe_balance = check_usdc_balance(w3, safe_address)
                print(f"   SAFE Wallet:  {safe_balance:,.2f} USDC ({safe_address[:10]}...)")
        except:
            pass

    usdc_balance = check_usdc_balance(w3, wallet_address)
    print(f"   {'PROXY' if use_proxy else 'SAFE'} Wallet: {usdc_balance:,.2f} USDC ({wallet_address[:10]}...)")

    if yes_token_id and no_token_id:
        yes_bal, no_bal = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)
        print(f"   YES Token:    {yes_bal:,.6f}")
        print(f"   NO Token:     {no_bal:,.6f}")
    else:
        yes_bal, no_bal = 0, 0
        print("   Token balances: Cannot check (no token IDs)")

    allowance = check_usdc_allowance(w3, wallet_address, CTF_ADDRESS)
    print(f"   CTF Allowance: {allowance:,.2f} USDC")

    if args.check_only:
        print("\n" + "=" * 70)
        print("CHECK COMPLETE")
        print("=" * 70)
        return

    # ==========================================================================
    # Redeem Mode
    # ==========================================================================
    if args.redeem:
        if not args.condition_id:
            print("\n   ERROR: --redeem requires --condition-id")
            sys.exit(1)

        if not market.get('resolved'):
            print("\n   WARNING: Market is not resolved yet!")
            print("   Redemption will return $0 if market is not resolved.")
            response = input("   Continue anyway? (y/N): ")
            if response.lower() != 'y':
                print("   Aborted.")
                return

        print("\n[4] REDEEM: Tokens -> USDC (via CTF Contract)")
        print(f"   Target: CTF Contract (0x4d97...)")
        print(f"   Using parent=0 for CLOB tokens")

        # CTF redeem uses index sets [1, 2] for YES and NO
        data = build_redeem_data(condition_id)

        # CTF redemption goes directly to CTF contract (not NegRisk Adapter)
        if use_proxy:
            result = client.execute(CTF_ADDRESS, data, "CTF Redemption via PolyGo", dry_run=args.dry_run)
            tx = result.get('transactionHash') if result else None
        else:
            tx = execute_via_safe(client, CTF_ADDRESS, data, "CTF Redemption via PolyGo", dry_run=args.dry_run)

        if tx:
            print(f"\n   REDEMPTION SUCCESSFUL!")

            if not args.dry_run:
                await asyncio.sleep(2)
                usdc_after = check_usdc_balance(w3, wallet_address)
                yes_after, no_after = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)
                print(f"\n   USDC Balance After: {usdc_after:,.2f} USDC")
                print(f"   USDC Received: {usdc_after - usdc_balance:,.2f} USDC")
                print(f"   YES Remaining: {yes_after:,.6f}")
                print(f"   NO Remaining:  {no_after:,.6f}")

        print("\n" + "=" * 70)
        return

    # ==========================================================================
    # Merge Only Mode
    # ==========================================================================
    if args.merge_only:
        if not args.condition_id:
            print("\n   ERROR: --merge-only requires --condition-id")
            sys.exit(1)

        if yes_bal < args.amount or no_bal < args.amount:
            print(f"\n   ERROR: Insufficient token balance for merge!")
            print(f"   Required: {args.amount:,.2f} YES + {args.amount:,.2f} NO")
            print(f"   Available: {yes_bal:,.6f} YES + {no_bal:,.6f} NO")
            sys.exit(1)

        print(f"\n[4] MERGE: {args.amount:,.2f} YES + {args.amount:,.2f} NO -> {args.amount:,.2f} USDC")
        print(f"   Target: CTF Contract (0x4d97...)")
        print(f"   Using parent=0 for CLOB tokens")

        data = build_merge_data(condition_id, amount_raw)

        # Merge goes directly to CTF contract (not NegRisk Adapter)
        if use_proxy:
            result = client.execute(CTF_ADDRESS, data, "CTF Merge via PolyGo", dry_run=args.dry_run)
            tx = result.get('transactionHash') if result else None
        else:
            tx = execute_via_safe(client, CTF_ADDRESS, data, "CTF Merge via PolyGo", dry_run=args.dry_run)

        if tx:
            print(f"\n   MERGE SUCCESSFUL!")

            if not args.dry_run:
                await asyncio.sleep(2)
                usdc_after = check_usdc_balance(w3, wallet_address)
                yes_after, no_after = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)
                print(f"\n   USDC Balance After: {usdc_after:,.2f} (+{usdc_after - usdc_balance:,.2f})")
                print(f"   YES Remaining: {yes_after:,.6f} (-{yes_bal - yes_after:,.6f})")
                print(f"   NO Remaining:  {no_after:,.6f} (-{no_bal - no_after:,.6f})")
        else:
            print(f"\n   MERGE FAILED!")

        print("\n" + "=" * 70)
        return

    # ==========================================================================
    # Check Balance Requirements (for split operations)
    # ==========================================================================
    if usdc_balance < args.amount:
        print(f"\n   ERROR: Insufficient USDC balance!")
        print(f"   Required: {args.amount:,.2f} USDC")
        print(f"   Available: {usdc_balance:,.2f} USDC")
        print(f"\n   Transfer USDC to wallet: {wallet_address}")
        sys.exit(1)

    # ==========================================================================
    # Step 4: Approve USDC (if needed)
    # ==========================================================================
    print("\n[4] Checking USDC approval...")

    if allowance < args.amount:
        print(f"   Current allowance ({allowance:,.2f}) < required ({args.amount:,.2f})")
        print("   Approving USDC to CTF contract...")

        approve_amount = int(1_000_000 * 1e6)  # 1M USDC
        data = build_approve_data(CTF_ADDRESS, approve_amount)

        if use_proxy:
            result = client.execute(USDC_ADDRESS, data, "USDC Approval for CTF", dry_run=args.dry_run)
            tx = result.get('transactionHash') if result else None
        else:
            tx = execute_via_safe(client, USDC_ADDRESS, data, "USDC Approval for CTF", dry_run=args.dry_run)

        if not tx:
            print("   FAILED: Could not approve USDC")
            sys.exit(1)

        print("   Approval complete!")
    else:
        print(f"   Allowance sufficient ({allowance:,.2f} USDC)")

    # ==========================================================================
    # Step 5: SPLIT (USDC -> YES + NO)
    # ==========================================================================
    print(f"\n[5] SPLIT: {args.amount:,.2f} USDC -> {args.amount:,.2f} YES + {args.amount:,.2f} NO")

    data = build_split_data(condition_id, amount_raw)
    print(f"   Condition ID: {condition_id[:20]}...")
    print(f"   Target: CTF Contract (0x4d97...)")
    print(f"   Using parent=0 for CLOB tokens")

    # Use CTF contract directly for CLOB tokens (not NegRisk Adapter!)
    if use_proxy:
        result = client.execute(CTF_ADDRESS, data, "CTF Split via PolyGo", dry_run=args.dry_run)
        tx1 = result.get('transactionHash') if result else None
    else:
        tx1 = execute_via_safe(client, CTF_ADDRESS, data, "CTF Split via PolyGo", dry_run=args.dry_run)

    if not tx1:
        print("   FAILED: Split operation failed")
        sys.exit(1)

    # Check balances after split
    if not args.dry_run:
        await asyncio.sleep(2)
        usdc_after_split = check_usdc_balance(w3, wallet_address)
        yes_after, no_after = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)

        print(f"\n   Balances after split:")
        print(f"   USDC:      {usdc_after_split:,.2f} (was {usdc_balance:,.2f})")
        print(f"   YES Token: {yes_after:,.6f} (was {yes_bal:,.6f})")
        print(f"   NO Token:  {no_after:,.6f} (was {no_bal:,.6f})")

    if args.split_only:
        print("\n" + "=" * 70)
        print("SPLIT COMPLETE (--split-only)")
        print("=" * 70)
        print(f"\nTo merge back, run:")
        print(f"python builder_tests/test_split_merge_redeem.py --wallet {args.wallet} --merge-only --amount {args.amount} -c {condition_id}")
        return

    # ==========================================================================
    # Step 6: MERGE (YES + NO -> USDC)
    # ==========================================================================
    print(f"\n[6] MERGE: {args.amount:,.2f} YES + {args.amount:,.2f} NO -> {args.amount:,.2f} USDC")
    print(f"   Target: CTF Contract (0x4d97...)")
    print(f"   Using parent=0 for CLOB tokens")

    data = build_merge_data(condition_id, amount_raw)

    # Use CTF contract directly for CLOB tokens (not NegRisk Adapter!)
    if use_proxy:
        result = client.execute(CTF_ADDRESS, data, "CTF Merge via PolyGo", dry_run=args.dry_run)
        tx2 = result.get('transactionHash') if result else None
    else:
        tx2 = execute_via_safe(client, CTF_ADDRESS, data, "CTF Merge via PolyGo", dry_run=args.dry_run)

    if not tx2:
        print("   FAILED: Merge operation failed")
        sys.exit(1)

    # Check balances after merge
    if not args.dry_run:
        await asyncio.sleep(2)
        usdc_after_merge = check_usdc_balance(w3, wallet_address)
        yes_after_merge, no_after_merge = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)

        print(f"\n   Balances after merge:")
        print(f"   USDC:      {usdc_after_merge:,.2f} (was {usdc_after_split:,.2f})")
        print(f"   YES Token: {yes_after_merge:,.6f} (was {yes_after:,.6f})")
        print(f"   NO Token:  {no_after_merge:,.6f} (was {no_after:,.6f})")

    # ==========================================================================
    # Step 7: SPLIT AGAIN (USDC -> YES + NO)
    # ==========================================================================
    print(f"\n[7] SPLIT AGAIN: {args.amount:,.2f} USDC -> {args.amount:,.2f} YES + {args.amount:,.2f} NO")
    print(f"   Target: CTF Contract (0x4d97...)")

    data = build_split_data(condition_id, amount_raw)

    # Use CTF contract directly for CLOB tokens (not NegRisk Adapter!)
    if use_proxy:
        result = client.execute(CTF_ADDRESS, data, "CTF Split #2 via PolyGo", dry_run=args.dry_run)
        tx3 = result.get('transactionHash') if result else None
    else:
        tx3 = execute_via_safe(client, CTF_ADDRESS, data, "CTF Split #2 via PolyGo", dry_run=args.dry_run)

    if not tx3:
        print("   FAILED: Second split operation failed")
        sys.exit(1)

    # Check final balances
    if not args.dry_run:
        await asyncio.sleep(2)
        usdc_final = check_usdc_balance(w3, wallet_address)
        yes_final, no_final = check_token_balances(w3, wallet_address, yes_token_id, no_token_id)

        print(f"\n   Final balances:")
        print(f"   USDC:      {usdc_final:,.2f}")
        print(f"   YES Token: {yes_final:,.6f}")
        print(f"   NO Token:  {no_final:,.6f}")

    # ==========================================================================
    # Summary
    # ==========================================================================
    print("\n" + "=" * 70)
    print("READY FOR REDEMPTION")
    print("=" * 70)
    print(f"\nMarket: {market.get('slug', 'N/A')}")
    print(f"Condition ID: {condition_id}")
    print(f"Tokens held: {args.amount:,.2f} YES + {args.amount:,.2f} NO")

    print(f"\nTo merge tokens back to USDC now:")
    print(f"python builder_tests/test_split_merge_redeem.py --wallet {args.wallet} --merge-only --amount {args.amount} -c {condition_id}")

    print(f"\nAfter market resolution, to redeem:")
    print(f"python builder_tests/test_split_merge_redeem.py --wallet {args.wallet} --redeem -c {condition_id}")

    print(f"\nExpected return: {args.amount:,.2f} USDC")
    print("(Winner pays $1/token, loser pays $0/token, you hold equal amounts)")
    print("=" * 70)


if __name__ == "__main__":
    asyncio.run(main())
