"""ContractGuard configuration: networks, DEXes, price feeds and tooling paths."""
from __future__ import annotations

import os
import platform
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = Path(os.environ.get("CG_DATA_DIR", ROOT / "data"))
RUNS_DIR = DATA_DIR / "runs"
LOG_DIR = DATA_DIR / "logs"

DB_URL = os.environ.get("CG_DATABASE_URL") or os.environ.get("DATABASE_URL") or f"sqlite:///{DATA_DIR / 'contractguard.db'}"
MAX_SCANS_PER_MINUTE = int(os.environ.get("CG_MAX_SCANS_PER_MINUTE", "20"))
RATE_LIMIT_PER_MINUTE = int(os.environ.get("CG_RATE_LIMIT_PER_MINUTE", "240"))
INLINE_WORKER = os.environ.get("CG_INLINE_WORKER", "1") == "1"
# Only scan contracts whose own liquidity (or a single pair pool) is at least this USD value.
# Set CG_MIN_LIQUIDITY_USD=0 to disable the floor.
MIN_LIQUIDITY_USD = float(os.environ.get("CG_MIN_LIQUIDITY_USD", "10000"))
API_KEY = os.environ.get("CG_API_KEY", "")
ADMIN_KEY = os.environ.get("CG_ADMIN_KEY", "")
ANALYST_KEY = os.environ.get("CG_ANALYST_KEY", "")
VIEWER_KEY = os.environ.get("CG_VIEWER_KEY", "")
REDIS_URL = os.environ.get("CG_REDIS_URL", "")

# ---- Tooling ---------------------------------------------------------------
TOOLS_DIR = ROOT / "tools"
SLITHER_BIN = os.environ.get("CG_SLITHER_BIN", str(BACKEND_DIR / ".venv" / "bin" / "slither"))
if not Path(SLITHER_BIN).exists():
    SLITHER_BIN = str(ROOT / ".venv" / "bin" / "slither")
MYTH_BIN = os.environ.get("CG_MYTH_BIN", str(ROOT / ".venv-myth2" / "bin" / "myth"))
ECHIDNA_BIN = os.environ.get("CG_ECHIDNA_BIN", str(TOOLS_DIR / "echidna"))
FORGE_BIN = os.environ.get("CG_FORGE_BIN", os.path.expanduser("~/.foundry/bin/forge"))
CAST_BIN = os.environ.get("CG_CAST_BIN", os.path.expanduser("~/.foundry/bin/cast"))
def _pick_solc() -> str:
    env = os.environ.get("CG_SOLC")
    if env:
        return env
    if platform.machine().lower() in ("aarch64", "arm64"):
        return str(TOOLS_DIR / "solc" / "solc-0.8.33-arm")
    native = Path(os.path.expanduser("~")) / "solc" / "solc-static-linux"
    if native.exists():
        return str(native)
    return str(TOOLS_DIR / "solc" / "solc-0.8.33-amd64")


NATIVE_SOLC = _pick_solc()
SOLC_SELECT_ARTIFACTS = Path(os.path.expanduser("~/.solc-select/artifacts"))
QEMU_X86 = os.environ.get("CG_QEMU_X86", "/home/max/toolchain/qemux/usr/bin/qemu-x86_64-static")
SEMGREP_BIN = os.environ.get("CG_SEMGREP_BIN", str(ROOT / ".venv" / "bin" / "semgrep"))
SANDBOX_MEM_MB = int(os.environ.get("CG_SANDBOX_MEM_MB", "2048"))
ADERYN_BIN = os.environ.get("CG_ADERYN_BIN", "")
MEDUSA_BIN = os.environ.get("CG_MEDUSA_BIN", str(TOOLS_DIR / "medusa" / "medusa-arm"))

DEPTH_TIMEOUTS = {
    "quick": {"slither": 60, "mythril": 45, "forge": 90, "echidna": 0},
    "standard": {"slither": 120, "mythril": 90, "forge": 120, "echidna": 60},
    "deep": {"slither": 180, "mythril": 150, "forge": 180, "echidna": 120},
}

# ---- Networks --------------------------------------------------------------
# Addresses are public protocol constants. Every RPC is overridable via env or
# per-scan custom RPC. Blockscout/Sourcify/Etherscan are the metadata sources.
WETH_POLY = "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619"
WETH_OPT = "0x4200000000000000000000000000000000000006"
WETH_ARB = "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"

CHAINS = {
    "ethereum": {
        "chain_id": 1, "aliases": ["eth", "mainnet"], "rpc_env": "ETH_RPC",
        "rpc": "https://eth.drpc.org",
        "blockscout": "https://eth.blockscout.com",
        "explorer": "https://etherscan.io",
        "wrapped": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        "wrapped_symbol": "WETH",
        "stables": {
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC",
            "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT",
            "0x6b175474e89094c44da98b954eedeac495271d0f": "DAI",
        },
        "feeds": {"0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": ("0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419", 8)},
        "v2_factories": {
            "uniswap_v2": "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
            "sushi_v2": "0xC0AEe478e3658e2610c5F7A4A2E1777cE9e4f2Ac",
        },
        "v3_factories": {"uniswap_v3": "0x1F98431c8aD98523631AE4a59f267346ea31F984"},
        "supports_sequencer": False,
    },
    "bsc": {
        "chain_id": 56, "aliases": ["bnb", "binance"], "rpc_env": "BSC_RPC",
        "rpc": "https://bsc-dataseed.binance.org",
        "blockscout": "https://bsc.blockscout.com",
        "explorer": "https://bscscan.com",
        "wrapped": "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
        "wrapped_symbol": "WBNB",
        "stables": {
            "0x55d398326f99059ff775485246999027b3197955": "USDT",
            "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": "USDC",
            "0xe9e7cea3dedca5984780bafc599bd69add087d56": "BUSD",
        },
        "feeds": {"0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c": ("0x0567F2323251f0Aab15c8dFb1967E4e8A7D42aeE", 8)},
        "v2_factories": {
            "pancake_v2": "0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73",
            "biswap_v2": "0x858E3312ed3A876947EA49d572A7C42DE08af7EE",
        },
        "v3_factories": {"pancake_v3": "0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"},
        "supports_sequencer": False,
    },
    "base": {
        "chain_id": 8453, "aliases": [], "rpc_env": "BASE_RPC",
        "rpc": "https://mainnet.base.org",
        "blockscout": "https://base.blockscout.com",
        "explorer": "https://basescan.org",
        "wrapped": WETH_OPT,
        "wrapped_symbol": "WETH",
        "stables": {
            "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC",
        },
        "feeds": {"0x4200000000000000000000000000000000000006": ("0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70", 8)},
        "v2_factories": {"uniswap_v2": "0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6"},
        "v3_factories": {"uniswap_v3": "0x33128a8fC17869897dcE68Ed026d694621f6FDfD"},
        "supports_sequencer": False,
    },
    "polygon": {
        "chain_id": 137, "aliases": ["matic"], "rpc_env": "POLYGON_RPC",
        "rpc": "https://polygon.drpc.org",
        "blockscout": "https://polygon.blockscout.com",
        "explorer": "https://polygonscan.com",
        "wrapped": "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
        "wrapped_symbol": "WMATIC",
        "stables": {
            "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "USDC",
            "0x2791bca1f2de4661ed88a30c99a7a9449aa84174": "USDC.e",
            "0xc2132d05d31c914a87c6611c10748aeb04b58e8f": "USDT",
            "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063": "DAI",
        },
        "feeds": {
            "0x0d500b1d8e8ef31e21c99d1db9a6444d3adf1270": ("0xAB594600376Ec9fD91F8d8Ce939d25C7c3273f0D", 8),
            "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619": ("0xF9680D99D6C9589e2a93a78A04A279e509205945", 8),
        },
        "v2_factories": {
            "quickswap": "0x5757371414417b8C6CAad45bAeF941aBc7d3Ab32",
            "sushi_v2": "0xC0AEe478e3658e2610c5F7A4A2E1777cE9e4f2Ac",
            "uniswap_v2": "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
        },
        "v3_factories": {
            "uniswap_v3": "0x1F98431c8aD98523631AE4a59f267346ea31F984",
            "quickswap_v3": "0x411b0fAcC2555C2e8b9619981Ee56c1E172B7F65",
        },
        "supports_sequencer": False,
    },
    "arbitrum": {
        "chain_id": 42161, "aliases": ["arb"], "rpc_env": "ARBITRUM_RPC",
        "rpc": "https://arb1.arbitrum.io/rpc",
        "blockscout": "https://arbitrum.blockscout.com",
        "explorer": "https://arbiscan.io",
        "wrapped": WETH_ARB,
        "wrapped_symbol": "WETH",
        "stables": {
            "0xaf88d065e77c8cc2239327c5edb3a432268e5831": "USDC",
            "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8": "USDC.e",
        },
        "feeds": {"0x82af49447d8a07e3bd95bd0d56f35241523fbab1": ("0x639Fe6ab55C921f74e7fac1ee960C0B6293ba612", 8)},
        "v2_factories": {"uniswap_v2": "0xf1D7CC64Fb4452F05c498126312eBE29f30Fbcf9"},
        "v3_factories": {
            "uniswap_v3": "0x1F98431c8aD98523631AE4a59f267346ea31F984",
            "sushi_v3": "0x1Af415a1EbA07a4986a52B6fe060d4F1F2E7De0e",
        },
        "supports_sequencer": True,
    },
    "optimism": {
        "chain_id": 10, "aliases": ["op"], "rpc_env": "OPTIMISM_RPC",
        "rpc": "https://mainnet.optimism.io",
        "blockscout": "https://optimism.blockscout.com",
        "explorer": "https://optimistic.etherscan.io",
        "wrapped": WETH_OPT,
        "wrapped_symbol": "WETH",
        "stables": {
            "0x0b2c639c533813f4aa9d7837caf62653d097ff85": "USDC",
            "0x7f5c764cbc14f9669b88837ca1490cca17c31607": "USDC.e",
        },
        "feeds": {"0x4200000000000000000000000000000000000006": ("0x13e3Ee699D1909E989722E753853AE30b17e08c5", 8)},
        "v2_factories": {"uniswap_v2": "0x0c3c9C5d8d0d8B4cE7b5f5C0d1a1b5C2F5f1e1A1"},
        "v3_factories": {"uniswap_v3": "0x1F98431c8aD98523631AE4a59f267346ea31F984"},
        "supports_sequencer": True,
    },
    "avalanche": {
        "chain_id": 43114, "aliases": ["avax"], "rpc_env": "AVALANCHE_RPC",
        "rpc": "https://api.avax.network/ext/bc/C/rpc",
        "blockscout": "https://avalanche.blockscout.com",
        "explorer": "https://snowtrace.io",
        "wrapped": "0xB31f66AA3C1e7853638fBdB70C85Bddee1a2e4B",
        "wrapped_symbol": "WAVAX",
        "stables": {
            "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": "USDC",
            "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7": "USDT",
        },
        "feeds": {"0xb31f66aa3c1e7853638fbdB70c85bddee1a2e4b".lower(): ("0x0A77230d17318075983913bC2145DB16C7366156", 8)},
        "v2_factories": {
            "traderjoe_v2": "0x9Ad6C38BE94206cA50bb0d90783181662f0Cfa10",
        },
        "v3_factories": {"uniswap_v3": "0x8eEF5a82E6Aa222a60F00974CBC045e4e1e4e4B9"},
        "supports_sequencer": False,
    },
}

NETWORK_ALIASES = {}
for _name, _cfg in CHAINS.items():
    NETWORK_ALIASES[_name] = _name
    for _a in _cfg.get("aliases", []):
        NETWORK_ALIASES[_a] = _name


def resolve_network(name: str) -> str:
    key = (name or "").strip().lower()
    if key not in NETWORK_ALIASES:
        raise ValueError(f"unsupported network: {name}")
    return NETWORK_ALIASES[key]


def rpc_url(chain: str, override: str | None = None) -> str:
    cfg = CHAINS[chain]
    if override:
        return override
    env = os.environ.get(cfg["rpc_env"])
    return env or cfg["rpc"]
