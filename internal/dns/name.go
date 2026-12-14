package dns

import (
	"fmt"
	"strings"
)

type Name []string

// PresentName writes a name in presentation format (RFC 1035 §5.1).
func PresentName(name Name) string {
	if len(name) == 0 {
		return "."
	}

	var b strings.Builder
	for _, label := range name {
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case strings.IndexByte(`.\"();@$`, c) >= 0:
				b.WriteByte('\\')
				b.WriteByte(c)
			case '!' <= c && c <= '~':
				b.WriteByte(c)
			default:
				fmt.Fprintf(&b, `\%03d`, c)
			}
		}
		b.WriteByte('.')
	}
	return b.String()
}

// ParseName reads a name in presentation format.
func ParseName(str string) (Name, error) {
	if str == "." {
		return nil, nil
	}

	var name []string
	var label []byte
	for i := 0; i < len(str); i++ {
		c := str[i]
		switch {
		case c == '.':
			if len(label) == 0 {
				return nil, fmt.Errorf("%w (empty label)", ErrName)
			}
			name = append(name, string(label))
			label = nil
		case c != '\\':
			label = append(label, c)
		case i+1 == len(str):
			return nil, fmt.Errorf("%w (backslash at end)", ErrName)
		case !isDigit(str[i+1]):
			label = append(label, str[i+1])
			i++
		default:
			if i+3 >= len(str) || !isDigit(str[i+2]) || !isDigit(str[i+3]) {
				return nil, fmt.Errorf(`%w (\DDD needs three digits)`, ErrName)
			}
			v := int(str[i+1]-'0')*100 + int(str[i+2]-'0')*10 + int(str[i+3]-'0')
			if v > 255 {
				return nil, fmt.Errorf(`%w (\%s is over 255)`, ErrName, str[i+1:i+4])
			}
			label = append(label, byte(v))
			i += 3
		}
	}

	if len(label) > 0 {
		name = append(name, string(label))
	}
	if len(name) == 0 {
		return nil, fmt.Errorf("%w (empty name)", ErrName)
	}
	if _, _, err := checkNameLength(name, 0); err != nil {
		return nil, err
	}
	return name, nil
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
