package traefikoidc

import (
	"strings"
	"text/template/parse"
)

// headerListDelimiters split one header value into several entries upstream.
const headerListDelimiters = ",;|"

// listSafeClaims removes the values that would add entries to a delimited
// header: list entries and map keys with a delimiter, and such scalar group or
// role claims. Other scalar claims can hold a comma, for example a name.
func (t *TraefikOidc) listSafeClaims(claims map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(claims))
	for name, value := range claims {
		if s, ok := value.(string); ok {
			listClaim := name == "groups" || name == "roles" || name == "role" ||
				name == t.groupClaimName || name == t.roleClaimName
			if !listClaim || !strings.ContainsAny(s, headerListDelimiters) {
				out[name] = s
			}
			continue
		}
		out[name] = listSafeValue(value)
	}
	return out
}

func listSafeValue(value interface{}) interface{} {
	switch v := value.(type) {
	case []interface{}:
		out := make([]interface{}, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.ContainsAny(s, headerListDelimiters) {
				continue
			}
			out = append(out, listSafeValue(item))
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, item := range v {
			if !strings.ContainsAny(key, headerListDelimiters) {
				out[key] = listSafeValue(item)
			}
		}
		return out
	}
	return value
}

// jsonOnlyTemplate reports whether every output of the template goes through
// toJson, which quotes each value, so the claims can stay complete.
func jsonOnlyTemplate(node parse.Node) bool {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return true
		}
		for _, child := range n.Nodes {
			if !jsonOnlyTemplate(child) {
				return false
			}
		}
		return true
	case *parse.TextNode:
		return true
	case *parse.ActionNode:
		if len(n.Pipe.Decl) > 0 {
			return true
		}
		last := n.Pipe.Cmds[len(n.Pipe.Cmds)-1]
		id, ok := last.Args[0].(*parse.IdentifierNode)
		return ok && id.Ident == "toJson"
	case *parse.IfNode:
		return jsonOnlyTemplate(n.List) && jsonOnlyTemplate(n.ElseList)
	case *parse.WithNode:
		return jsonOnlyTemplate(n.List) && jsonOnlyTemplate(n.ElseList)
	}
	return false
}
