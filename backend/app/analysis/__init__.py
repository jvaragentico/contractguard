"""Independent analysis modules (A-E) with a unified finding format."""
from . import token_accounting, oracle, amm, econ, general, advanced

MODULES = [
    ("A_token_accounting", token_accounting),
    ("B_oracle", oracle),
    ("C_amm", amm),
    ("D_defi_econ", econ),
    ("E_general", general),
    ("F_advanced", advanced),
]


def run_all(ctx: dict) -> list[dict]:
    findings: list[dict] = []
    for name, mod in MODULES:
        try:
            res = mod.analyze(ctx)
            for f in res:
                f.setdefault("module", name)
            findings.extend(res)
        except Exception as e:  # one module failing must not hide others
            ctx.setdefault("module_errors", {})[name] = str(e)
    return findings
