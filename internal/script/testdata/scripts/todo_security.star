# No "TODO-SECURITY" marker is left in source code: the marker means "this is not safe yet".

SOURCES = ["**/*.go", "**/*.py", "**/*.js", "**/*.ts", "**/*.rs", "**/*.java", "**/*.kt", "**/*.c", "**/*.h"]

def check():
    for path in files(*SOURCES):
        hits = grep(r"\bTODO-SECURITY\b", path)
        if hits == None:
            continue  # the host has reported the file as not examined
        for m in hits:
            report(
                id = "todo-security",
                severity = "medium",
                title = "보안 작업이 끝나지 않았다는 표식(TODO-SECURITY)이 남아 있어요",
                remediation = "표식이 가리키는 작업을 끝내고 표식을 지워 주세요.",
                path = path,
                line = m.line,
                evidence = safe_text(m.text.strip(), 160),
                anchor = m.text.strip(),
            )
