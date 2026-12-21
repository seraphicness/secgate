# Every Dockerfile pins the image it builds on by digest ("FROM image@sha256:...").
#
# A tag can be moved to other content at any time; a digest cannot. Stages of the same file
# ("FROM builder") and "scratch" are not images and are passed over. An image named through a
# build argument ("FROM $BASE") cannot be judged here and is reported too, with a lower confidence.

DOCKERFILES = ["**/Dockerfile", "**/Dockerfile.*", "**/*.Dockerfile"]

# Files that are named like a Dockerfile but are documentation.
DOCUMENTS = (".md", ".txt", ".rst", ".adoc")

def image_of(text):
    """Returns the image and the stage name of a FROM line, or None when the line has no image."""
    words = [w for w in text.split() if not w.startswith("--")]
    if len(words) < 2:
        return None
    stage = ""
    if len(words) >= 4 and words[2].lower() == "as":
        stage = words[3].lower()
    return (words[1], stage)

def check():
    for path in files(*DOCKERFILES):
        if path.lower().endswith(DOCUMENTS):
            continue
        found = grep(r"^\s*(?i:FROM)\s", path)
        if found == None:
            continue  # the host has reported the file as not examined
        stages = []
        for m in found:
            parsed = image_of(m.text)
            if parsed == None:
                continue
            image, stage = parsed
            earlier = image.lower() in stages
            if stage:
                stages.append(stage)
            if earlier or image == "scratch" or "@sha256:" in image:
                continue
            report(
                id = "unpinned-base",
                kind = "supply-chain",
                severity = "medium",
                confidence = "medium" if image.startswith("$") else "high",
                title = "Dockerfile 의 기반 이미지가 다이제스트로 고정되어 있지 않아요",
                description = "태그는 언제든 다른 이미지를 가리키게 바뀔 수 있어요. 다이제스트(@sha256:...)로 고정해야 빌드에 들어가는 이미지가 바뀌지 않아요.",
                remediation = "FROM 줄의 이미지 뒤에 @sha256:<다이제스트> 를 붙여 주세요.",
                path = path,
                line = m.line,
                evidence = safe_text(m.text.strip()),
                anchor = image,
                cwe = ["CWE-494"],
            )
