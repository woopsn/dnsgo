package dns

import (
	"strings"
)

func PresentName(name []string) string {
	val := ""

	for _, l := range name {
		val += strings.ReplaceAll(l, ".", "\\.") + "."
	}

	return val
}

func ParseName(str string) []string {
	var name []string
	var esc bool = false
	var idx int = 0

	str = strings.TrimSuffix(str, ".")

	for i, c := range str {
		if c == '\\' {
			esc = true
			continue
		} else if c == '.' && !esc {
			name = append(name, str[idx:i])
			idx = i + 1
		}
		esc = false
	}

	name = append(name, str[idx:])

	return name
}
