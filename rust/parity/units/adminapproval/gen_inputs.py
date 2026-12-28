import json
cases = [("is_admin_role", [r]) for r in ["admin", "superadmin", "Admin", "", None, "user", "operator", " admin", "admin\n", "root"]]
cases += [("waiver", [v]) for v in [[], ["a"], ["a", "b", "a"], ["production host", "template requires approval", "production host"], "abc", ["é", "é"], [1, 1, 2], {"a": 1, "b": 2}, None, 5]]
for fn, a in cases: print(json.dumps({"fn": fn, "args": a}))
