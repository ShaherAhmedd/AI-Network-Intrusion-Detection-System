
"""Render the existing standalone evaluation page inside a SOC tab."""

import ast
from functools import lru_cache
from pathlib import Path

PAGE = (
    Path(__file__).resolve().parent
    / "pages"
    / "6_Deep_Learning_Evaluation.py"
)


@lru_cache(maxsize=1)
def compiled_page():
    source = PAGE.read_text(encoding="utf-8-sig")
    tree = ast.parse(source, filename=str(PAGE))

    # Only remove standalone page configuration.
    # All evaluation and model code remains unchanged.
    tree.body = [
        node for node in tree.body
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and isinstance(node.value.func.value, ast.Name)
            and node.value.func.value.id == "st"
            and node.value.func.attr == "set_page_config"
        )
    ]

    ast.fix_missing_locations(tree)
    return compile(tree, str(PAGE), "exec")


def render_evaluation():
    namespace = {
        "__file__": str(PAGE),
        "__name__": "nidps_dl_evaluation_tab",
    }
    exec(compiled_page(), namespace)
