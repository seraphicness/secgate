package zap

import "sort"

// The scan rule catalogue of the pinned ZAP image (2.17.1), as the image itself lists it: the release add-ons
// "ascanrules" and "pscanrules" and what other bundled add-ons contribute (recorded with ZAP's API views
// ascan/view/scanners and pscan/view/scanners from the pinned image; testdata/catalogue holds the record).
//
// Active scanning is an allowlist. The scan policy secgate writes switches every rule off by default and then
// switches on, one by one, the rules below. A rule that a later image adds is therefore off until someone
// decides about it here; TestCatalogueComplete fails when the recorded catalogue holds a rule that is in neither
// list.

// activeAllowed are the active rules that run against an authorised staging target. None of them is meant to
// change data, exhaust the server or make the target contact another host.
var activeAllowed = map[int]string{
	0:     "Directory Browsing",
	6:     "Path Traversal",
	10045: "Source Code Disclosure - /WEB-INF Folder",
	10047: "HTTPS Content Available via HTTP",
	10058: "GET for POST",
	10104: "User Agent Fuzzer",
	10106: "HTTP Only Site",
	20017: "Source Code Disclosure - CVE-2012-1823",
	20018: "Remote Code Execution - CVE-2012-1823",
	20019: "External Redirect",
	40003: "CRLF Injection",
	40008: "Parameter Tampering",
	40009: "Server Side Include",
	40012: "Cross Site Scripting (Reflected)",
	40018: "SQL Injection",
	40028: "ELMAH Information Leak",
	40029: "Trace.axd Information Leak",
	40032: ".htaccess Information Leak",
	40034: ".env Information Leak",
	40035: "Hidden File Finder",
	40042: "Spring Actuator Information Leak",
	40045: "Spring4Shell",
	90017: "XSLT Injection",
	90019: "Server Side Code Injection",
	90020: "Remote OS Command Injection",
	90021: "XPath Injection",
	90023: "XML External Entity Attack",
	90024: "Generic Padding Oracle",
	90034: "Cloud Metadata Potentially Exposed",
	90035: "Server Side Template Injection",
}

// activeExcluded are the active rules of the catalogue that never run, with the reason (shown in every result
// that ran an active scan, so the reader knows what was not tried).
var activeExcluded = map[int]string{
	7:      "Remote File Inclusion: 대상 서버가 바깥 주소를 불러오게 만들어요 (범위 밖 통신)",
	10048:  "Shell Shock: 판정에 서버를 재우는(sleep) 요청을 써요",
	20015:  "Heartbleed: 서버 메모리를 읽어 내는 공격이에요",
	30001:  "Buffer Overflow: 서버를 죽이려는 큰 입력을 보내요",
	30002:  "Format String Error: 서버를 죽일 수 있는 입력을 보내요",
	40014:  "Cross Site Scripting (Persistent): 공격 값을 애플리케이션에 저장해요 (데이터 변경)",
	40016:  "Cross Site Scripting (Persistent) - Prime: 공격 값을 애플리케이션에 저장해요 (데이터 변경)",
	40017:  "Cross Site Scripting (Persistent) - Spider: 공격 값을 애플리케이션에 저장해요 (데이터 변경)",
	40019:  "SQL Injection - MySQL (Time Based): 서버를 재우는 요청이에요",
	40020:  "SQL Injection - Hypersonic SQL (Time Based): 서버를 재우는 요청이에요",
	40021:  "SQL Injection - Oracle (Time Based): 서버를 재우는 요청이에요",
	40022:  "SQL Injection - PostgreSQL (Time Based): 서버를 재우는 요청이에요",
	40026:  "Cross Site Scripting (DOM Based): 잠긴 컨테이너 안에서 브라우저가 뜨지 않아요",
	40027:  "SQL Injection - MsSQL (Time Based): 서버를 재우는 요청이에요",
	40043:  "Log4Shell: 대상이 바깥 OAST 서버에 접속하게 만들어요 (범위 밖 통신)",
	40044:  "Exponential Entity Expansion (Billion Laughs Attack): 서비스 거부 공격이에요",
	40048:  "Remote Code Execution (React2Shell): 보내는 값이 무해한지 확인하지 못했어요",
	50000:  "Script Active Scan Rules: 정해지지 않은 스크립트를 실행해요",
	90026:  "SOAP Action Spoofing: 정식(release) 규칙이 아니에요 (beta)",
	90029:  "SOAP XML Injection: 정식(release) 규칙이 아니에요 (beta)",
	90036:  "Server Side Template Injection (Blind): 서버를 재우는 요청이에요",
	90037:  "Remote OS Command Injection (Time Based): 서버를 재우는 요청이에요",
	100043: "Swagger UI Secret & Vulnerability Detector: 정식(release) 규칙이 아니에요 (alpha)",
}

// passiveOff are passive rules switched off: they say nothing about the target.
var passiveOff = map[int]string{
	10116: "ZAP is Out of Date: 대상이 아니라 ZAP 자신에 대한 알림이에요",
	50001: "Script Passive Scan Rules: 정해지지 않은 스크립트를 실행해요",
}

// passiveCatalogue lists the passive rule ids of the pinned image. An alert from one of these came from what
// was read, not from an attack.
var passiveCatalogue = map[int]bool{
	2: true, 3: true, 10003: true, 10009: true, 10010: true, 10011: true, 10015: true, 10017: true, 10019: true,
	10020: true, 10021: true, 10023: true, 10024: true, 10025: true, 10027: true, 10028: true, 10029: true,
	10030: true, 10031: true, 10032: true, 10033: true, 10034: true, 10035: true, 10036: true, 10037: true,
	10038: true, 10039: true, 10040: true, 10041: true, 10042: true, 10043: true, 10044: true, 10050: true,
	10052: true, 10054: true, 10055: true, 10056: true, 10057: true, 10061: true, 10062: true, 10096: true,
	10097: true, 10098: true, 10105: true, 10108: true, 10109: true, 10111: true, 10112: true, 10113: true,
	10115: true, 10116: true, 10202: true, 20020: true, 50001: true, 50003: true, 90001: true, 90002: true,
	90003: true, 90011: true, 90022: true, 90030: true, 90033: true,
}

// isActiveRule reports whether an alert's plugin id belongs to an active rule of the catalogue.
func isActiveRule(id int) bool {
	_, allowed := activeAllowed[id]
	_, excluded := activeExcluded[id]
	return allowed || excluded
}

func sortedIDs[V any](m map[int]V) []int {
	ids := make([]int, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}
