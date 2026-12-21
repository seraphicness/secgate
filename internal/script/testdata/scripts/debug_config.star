# Configuration files do not switch debugging on: no key named "debug" (any case) set to true,
# at any depth, in a JSON, YAML or TOML file.

FORMATS = {
    "json": ["**/*.json"],
    "yaml": ["**/*.yaml", "**/*.yml"],
    "toml": ["**/*.toml"],
}

READERS = {"json": read_json, "yaml": read_yaml, "toml": read_toml}

MAX_VALUES = 50000

def debug_keys(doc):
    """Returns the paths of the keys named debug that are set to true, and whether the walk finished.

    The dialect has no recursion, so the document is walked with a stack of its own."""
    stack = [("", doc)]
    hits = []
    for _ in range(MAX_VALUES):
        if not stack:
            return hits, True
        where, value = stack.pop()
        if type(value) == "dict":
            for key, item in value.items():
                here = where + "." + key if where else key
                if key.lower() == "debug" and item == True:
                    hits.append(here)
                stack.append((here, item))
        elif type(value) == "list":
            for i, item in enumerate(value):
                stack.append(("%s[%d]" % (where, i), item))
    return hits, not stack

def check():
    for fmt in ["json", "yaml", "toml"]:
        for path in files(*FORMATS[fmt]):
            doc = READERS[fmt](path)
            if doc == None:
                continue  # the host has reported the file as not examined
            hits, finished = debug_keys(doc)
            for key in sorted(hits):
                report(
                    id = "debug-enabled",
                    kind = "config",
                    severity = "high",
                    title = "설정 파일에서 디버그 모드가 켜져 있어요",
                    description = "디버그 모드는 오류의 자세한 내용이나 내부 상태를 밖으로 보여 줄 수 있어요.",
                    remediation = "배포되는 설정에서는 debug 를 false 로 두세요.",
                    path = path,
                    evidence = safe_text(key) + " = true",
                    anchor = key,
                    cwe = ["CWE-489"],
                )
            if not finished:
                report(
                    id = "too-many-values",
                    kind = "gap",
                    severity = "medium",
                    title = "설정 파일의 값이 너무 많아서 끝까지 보지 못했어요",
                    path = path,
                )
