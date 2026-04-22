from __future__ import annotations

import ast
import operator
from typing import Any


ALLOWED_FUNCS = {"len": len, "any": any, "all": all}
ALLOWED_STRING_METHODS = {
    "isalnum",
    "isalpha",
    "isascii",
    "isdigit",
    "islower",
    "isspace",
    "istitle",
    "isupper",
    "endswith",
    "startswith",
}


class SafeExpressionError(ValueError):
    pass


class SafeEvaluator(ast.NodeVisitor):
    def __init__(self, context: dict[str, Any]):
        self.context = dict(context)

    def visit(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Expression):
            return self.visit(node.body)
        return super().visit(node)

    def generic_visit(self, node: ast.AST) -> Any:
        raise SafeExpressionError(f"Unsafe expression node: {node.__class__.__name__}")

    def visit_Constant(self, node: ast.Constant) -> Any:
        if isinstance(node.value, (str, int, float, bool, type(None))):
            return node.value
        raise SafeExpressionError("Unsupported constant")

    def visit_Name(self, node: ast.Name) -> Any:
        if node.id in self.context:
            return self.context[node.id]
        raise SafeExpressionError(f"Unknown name: {node.id}")

    def visit_UnaryOp(self, node: ast.UnaryOp) -> Any:
        if isinstance(node.op, ast.Not):
            return not bool(self.visit(node.operand))
        raise SafeExpressionError("Only boolean not is allowed")

    def visit_BoolOp(self, node: ast.BoolOp) -> bool:
        if isinstance(node.op, ast.And):
            return all(bool(self.visit(value)) for value in node.values)
        if isinstance(node.op, ast.Or):
            return any(bool(self.visit(value)) for value in node.values)
        raise SafeExpressionError("Unsupported boolean operator")

    def visit_Compare(self, node: ast.Compare) -> bool:
        left = self.visit(node.left)
        comparisons = {
            ast.Eq: operator.eq,
            ast.NotEq: operator.ne,
            ast.Lt: operator.lt,
            ast.LtE: operator.le,
            ast.Gt: operator.gt,
            ast.GtE: operator.ge,
            ast.In: lambda a, b: a in b,
            ast.NotIn: lambda a, b: a not in b,
        }
        for op_node, comparator in zip(node.ops, node.comparators):
            right = self.visit(comparator)
            op_type = type(op_node)
            if op_type not in comparisons:
                raise SafeExpressionError("Unsupported comparison operator")
            if not comparisons[op_type](left, right):
                return False
            left = right
        return True

    def visit_Call(self, node: ast.Call) -> Any:
        if node.keywords:
            raise SafeExpressionError("Keyword arguments are not allowed in validation rules")

        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name not in ALLOWED_FUNCS:
                raise SafeExpressionError(f"Function {func_name!r} is not allowed")
            args = [self._eval_arg(arg) for arg in node.args]
            return ALLOWED_FUNCS[func_name](*args)

        if isinstance(node.func, ast.Attribute):
            target = self.visit(node.func.value)
            method_name = node.func.attr
            if not isinstance(target, str):
                raise SafeExpressionError("Only string methods are allowed")
            if method_name not in ALLOWED_STRING_METHODS:
                raise SafeExpressionError(f"String method {method_name!r} is not allowed")
            args = [self.visit(arg) for arg in node.args]
            return getattr(target, method_name)(*args)

        raise SafeExpressionError("Unsupported call target")

    def visit_GeneratorExp(self, node: ast.GeneratorExp):
        if len(node.generators) != 1:
            raise SafeExpressionError("Only one generator clause is allowed")
        generator = node.generators[0]
        if not isinstance(generator.target, ast.Name):
            raise SafeExpressionError("Generator target must be a variable name")
        iterable = self.visit(generator.iter)
        target_name = generator.target.id

        def _iterator():
            original = self.context.get(target_name, None)
            had_original = target_name in self.context
            try:
                for item in iterable:
                    self.context[target_name] = item
                    if all(bool(self.visit(condition)) for condition in generator.ifs):
                        yield self.visit(node.elt)
            finally:
                if had_original:
                    self.context[target_name] = original
                else:
                    self.context.pop(target_name, None)

        return _iterator()

    def _eval_arg(self, node: ast.AST) -> Any:
        if isinstance(node, ast.GeneratorExp):
            return self.visit_GeneratorExp(node)
        return self.visit(node)


def safe_eval(expr: str, context: dict[str, Any]) -> bool:
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise SafeExpressionError(f"Invalid validation expression: {exc}") from exc
    return bool(SafeEvaluator(context).visit(tree))
