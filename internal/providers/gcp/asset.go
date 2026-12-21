package gcp

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// asset is one Cloud Asset Inventory asset, as far as this provider reads it. The resource representation is
// kept as the generic tree it was decoded into; rules look fields up exactly and treat a value of another type
// as unreadable, never as absent.
type asset struct {
	Name      string
	Type      string
	Ancestors []string
	// Data is resource.data; nil when the input carried no resource content for the asset.
	Data map[string]any
	// Policy is the IAM policy; nil when the input carried none for the asset.
	Policy *iamPolicy
	// Where names the input the asset was read from, for gaps ("<file> 줄 12").
	Where string
}

type iamPolicy struct {
	Bindings []binding
	Audit    []auditConfig
}

type binding struct {
	Role        string
	Members     []string
	Conditional bool
}

type auditConfig struct {
	Service string
	Logs    []auditLog
}

type auditLog struct {
	Type     string
	Exempted []string
}

// The fields of the documented representations (Asset, Resource, IAM Policy and its parts). A field outside
// these lists is reported as a gap: it is something the export holds that this provider did not read.
var (
	assetFields = set("name", "assetType", "resource", "iamPolicy", "orgPolicy", "accessPolicy", "accessLevel",
		"servicePerimeter", "osInventory", "relatedAssets", "relatedAsset", "ancestors", "updateTime", "assetExceptions")
	resourceFields  = set("version", "discoveryDocumentUri", "discoveryName", "resourceUrl", "parent", "data", "location")
	policyFields    = set("version", "bindings", "auditConfigs", "etag")
	bindingFields   = set("role", "members", "condition")
	auditFields     = set("service", "auditLogConfigs")
	auditLogFields  = set("logType", "exemptedMembers")
	searchFields    = set("resource", "assetType", "project", "folders", "organization", "policy", "explanation")
	unexaminedParts = []string{"orgPolicy", "accessPolicy", "accessLevel", "servicePerimeter", "osInventory", "relatedAssets", "relatedAsset", "assetExceptions"}
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var (
	// assetName is a full resource name: "//<service>/<path>", printable ASCII without spaces.
	assetName = regexp.MustCompile(`^//[a-z0-9.-]{1,100}\.googleapis\.com/[!-~]{1,1000}$`)
	// assetTypeRe is "<service>.googleapis.com/<Kind>".
	assetTypeRe = regexp.MustCompile(`^[a-z0-9.-]{1,100}\.googleapis\.com/[A-Za-z0-9]{1,100}$`)
	// ancestorRe is one entry of Asset.ancestors.
	ancestorRe = regexp.MustCompile(`^(projects|folders|organizations)/[0-9]{1,30}$`)
)

// parsed is what was learned from one record besides the asset itself.
type parsed struct {
	// Unknown lists fields outside the documented representation, as paths ("iamPolicy.denyRules").
	Unknown []string
	// Unexamined lists documented parts this provider does not read (orgPolicy, osInventory, …).
	Unexamined []string
}

// parseAsset reads one record of an export (an Asset). An error means the record cannot be used at all.
func parseAsset(v any, where string) (*asset, parsed, error) {
	var p parsed
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, p, fmt.Errorf("자산이 JSON 객체가 아니에요")
	}
	a := &asset{Where: where}
	for k := range obj {
		if !assetFields[k] {
			p.Unknown = append(p.Unknown, k)
		}
	}
	var err error
	if a.Name, err = requiredString(obj, "name", assetName); err != nil {
		return nil, p, err
	}
	if a.Type, err = requiredString(obj, "assetType", assetTypeRe); err != nil {
		return nil, p, err
	}
	if a.Ancestors, err = ancestors(obj["ancestors"], "ancestors"); err != nil {
		return nil, p, err
	}
	if raw, present := obj["resource"]; present {
		res, ok := raw.(map[string]any)
		if !ok {
			return nil, p, fmt.Errorf("resource 가 객체가 아니에요")
		}
		for k := range res {
			if !resourceFields[k] {
				p.Unknown = append(p.Unknown, "resource."+k)
			}
		}
		data, present := res["data"]
		if !present {
			return nil, p, fmt.Errorf("resource 에 data 가 없어요")
		}
		if a.Data, ok = data.(map[string]any); !ok {
			return nil, p, fmt.Errorf("resource.data 가 객체가 아니에요")
		}
	}
	if raw, present := obj["iamPolicy"]; present {
		pol, unknown, err := parsePolicy(raw, "iamPolicy")
		if err != nil {
			return nil, p, err
		}
		a.Policy = pol
		p.Unknown = append(p.Unknown, unknown...)
	}
	for _, part := range unexaminedParts {
		if _, present := obj[part]; present {
			p.Unexamined = append(p.Unexamined, part)
		}
	}
	sort.Strings(p.Unknown)
	return a, p, nil
}

// parseSearchResult reads one element of the output of `gcloud asset search-all-iam-policies` (an
// IamPolicySearchResult) into an asset that carries only an IAM policy.
func parseSearchResult(v any, where string) (*asset, parsed, error) {
	var p parsed
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, p, fmt.Errorf("검색 결과가 JSON 객체가 아니에요")
	}
	for k := range obj {
		if !searchFields[k] {
			p.Unknown = append(p.Unknown, k)
		}
	}
	a := &asset{Where: where}
	var err error
	if a.Name, err = requiredString(obj, "resource", assetName); err != nil {
		return nil, p, err
	}
	if a.Type, err = requiredString(obj, "assetType", assetTypeRe); err != nil {
		return nil, p, err
	}
	// The project, the folders and the organization stand in for Asset.ancestors: scope needs membership, not order.
	if raw, present := obj["project"]; present {
		s, ok := raw.(string)
		if !ok || !ancestorRe.MatchString(s) || !strings.HasPrefix(s, "projects/") {
			return nil, p, fmt.Errorf("project 는 \"projects/<번호>\" 여야 해요")
		}
		a.Ancestors = append(a.Ancestors, s)
	}
	folders, err := ancestors(obj["folders"], "folders")
	if err != nil {
		return nil, p, err
	}
	for _, f := range folders {
		if !strings.HasPrefix(f, "folders/") {
			return nil, p, fmt.Errorf("folders 에 폴더가 아닌 %q 가 있어요", shown(f, 40))
		}
	}
	a.Ancestors = append(a.Ancestors, folders...)
	if raw, present := obj["organization"]; present {
		s, ok := raw.(string)
		if !ok || (s != "" && (!ancestorRe.MatchString(s) || !strings.HasPrefix(s, "organizations/"))) {
			return nil, p, fmt.Errorf("organization 은 \"organizations/<번호>\" 여야 해요")
		}
		if s != "" {
			a.Ancestors = append(a.Ancestors, s)
		}
	}
	raw, present := obj["policy"]
	if !present {
		return nil, p, fmt.Errorf("policy 가 없어요")
	}
	pol, unknown, err := parsePolicy(raw, "policy")
	if err != nil {
		return nil, p, err
	}
	a.Policy = pol
	p.Unknown = append(p.Unknown, unknown...)
	if _, present := obj["explanation"]; present {
		p.Unexamined = append(p.Unexamined, "explanation")
	}
	sort.Strings(p.Unknown)
	return a, p, nil
}

func requiredString(obj map[string]any, key string, shape *regexp.Regexp) (string, error) {
	raw, present := obj[key]
	if !present {
		return "", fmt.Errorf("%s 가 없어요", key)
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s 가 문자열이 아니에요", key)
	}
	if !shape.MatchString(s) {
		return "", fmt.Errorf("%s 의 모양이 문서와 달라요: %q", key, shown(s, 80))
	}
	return s, nil
}

func ancestors(raw any, key string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s 가 배열이 아니에요", key)
	}
	if len(arr) > 64 {
		return nil, fmt.Errorf("%s 가 너무 길어요", key)
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok || !ancestorRe.MatchString(s) {
			return nil, fmt.Errorf("%s 에 모양이 다른 값이 있어요", key)
		}
		out = append(out, s)
	}
	return out, nil
}

// parsePolicy reads an IAM policy. A binding or an audit configuration of an unexpected shape makes the whole
// policy unusable: a grant that cannot be read must not be taken for no grant.
func parsePolicy(raw any, at string) (*iamPolicy, []string, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("%s 가 객체가 아니에요", at)
	}
	var unknown []string
	for k := range obj {
		if !policyFields[k] {
			unknown = append(unknown, at+"."+k)
		}
	}
	pol := &iamPolicy{}
	bindings, err := objects(obj["bindings"], at+".bindings")
	if err != nil {
		return nil, nil, err
	}
	for i, b := range bindings {
		where := fmt.Sprintf("%s.bindings[%d]", at, i)
		for k := range b {
			if !bindingFields[k] {
				unknown = append(unknown, where+"."+k)
			}
		}
		role, ok := b["role"].(string)
		if !ok || role == "" {
			return nil, nil, fmt.Errorf("%s.role 가 없거나 문자열이 아니에요", where)
		}
		members, err := strings_(b["members"], where+".members")
		if err != nil {
			return nil, nil, err
		}
		_, conditional := b["condition"]
		pol.Bindings = append(pol.Bindings, binding{Role: role, Members: members, Conditional: conditional && b["condition"] != nil})
	}
	audits, err := objects(obj["auditConfigs"], at+".auditConfigs")
	if err != nil {
		return nil, nil, err
	}
	for i, c := range audits {
		where := fmt.Sprintf("%s.auditConfigs[%d]", at, i)
		for k := range c {
			if !auditFields[k] {
				unknown = append(unknown, where+"."+k)
			}
		}
		service, ok := c["service"].(string)
		if !ok || service == "" {
			return nil, nil, fmt.Errorf("%s.service 가 없거나 문자열이 아니에요", where)
		}
		cfg := auditConfig{Service: service}
		logs, err := objects(c["auditLogConfigs"], where+".auditLogConfigs")
		if err != nil {
			return nil, nil, err
		}
		for j, l := range logs {
			lw := fmt.Sprintf("%s.auditLogConfigs[%d]", where, j)
			for k := range l {
				if !auditLogFields[k] {
					unknown = append(unknown, lw+"."+k)
				}
			}
			typ, ok := l["logType"].(string)
			if !ok {
				return nil, nil, fmt.Errorf("%s.logType 가 없거나 문자열이 아니에요", lw)
			}
			exempted, err := strings_(l["exemptedMembers"], lw+".exemptedMembers")
			if err != nil {
				return nil, nil, err
			}
			cfg.Logs = append(cfg.Logs, auditLog{Type: typ, Exempted: exempted})
		}
		pol.Audit = append(pol.Audit, cfg)
	}
	return pol, unknown, nil
}

// objects reads an optional array of objects.
func objects(raw any, at string) ([]map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s 가 배열이 아니에요", at)
	}
	out := make([]map[string]any, 0, len(arr))
	for i, e := range arr {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s[%d] 가 객체가 아니에요", at, i)
		}
		out = append(out, o)
	}
	return out, nil
}

// strings_ reads an optional array of strings.
func strings_(raw any, at string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%s 가 배열이 아니에요", at)
	}
	out := make([]string, 0, len(arr))
	for i, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] 가 문자열이 아니에요", at, i)
		}
		out = append(out, s)
	}
	return out, nil
}

// at walks object keys; a missing key yields (nil, false).
func at(root map[string]any, keys ...string) (any, bool, error) {
	var cur any = root
	for i, k := range keys {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("%s 가 객체가 아니에요", strings.Join(keys[:i], "."))
		}
		v, present := obj[k]
		if !present || v == nil {
			return nil, false, nil
		}
		cur = v
	}
	return cur, true, nil
}

func str(root map[string]any, keys ...string) (string, bool, error) {
	v, ok, err := at(root, keys...)
	if err != nil || !ok {
		return "", ok, err
	}
	s, isStr := v.(string)
	if !isStr {
		return "", false, fmt.Errorf("%s 가 문자열이 아니에요", strings.Join(keys, "."))
	}
	return s, true, nil
}

func boolean(root map[string]any, keys ...string) (bool, bool, error) {
	v, ok, err := at(root, keys...)
	if err != nil || !ok {
		return false, ok, err
	}
	b, isBool := v.(bool)
	if !isBool {
		return false, false, fmt.Errorf("%s 가 참/거짓 값이 아니에요", strings.Join(keys, "."))
	}
	return b, true, nil
}

func list(root map[string]any, keys ...string) ([]any, error) {
	v, ok, err := at(root, keys...)
	if err != nil || !ok {
		return nil, err
	}
	arr, isArr := v.([]any)
	if !isArr {
		return nil, fmt.Errorf("%s 가 배열이 아니에요", strings.Join(keys, "."))
	}
	return arr, nil
}

func objList(root map[string]any, keys ...string) ([]map[string]any, error) {
	arr, err := list(root, keys...)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(arr))
	for i, e := range arr {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s[%d] 가 객체가 아니에요", strings.Join(keys, "."), i)
		}
		out = append(out, o)
	}
	return out, nil
}

func strList(root map[string]any, keys ...string) ([]string, error) {
	arr, err := list(root, keys...)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(arr))
	for i, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] 가 문자열이 아니에요", strings.Join(keys, "."), i)
		}
		out = append(out, s)
	}
	return out, nil
}

// strMap reads an object whose values are all strings (environment variables of a function).
func strMap(root map[string]any, keys ...string) (map[string]string, error) {
	v, ok, err := at(root, keys...)
	if err != nil || !ok {
		return nil, err
	}
	obj, isObj := v.(map[string]any)
	if !isObj {
		return nil, fmt.Errorf("%s 가 객체가 아니에요", strings.Join(keys, "."))
	}
	out := make(map[string]string, len(obj))
	for k, e := range obj {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s.%s 가 문자열이 아니에요", strings.Join(keys, "."), k)
		}
		out[k] = s
	}
	return out, nil
}
