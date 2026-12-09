package processhost

import "unicode/utf8"

// utf8String decodes like Node's Buffer.toString('utf8') / WHATWG UTF-8:
// each maximal invalid subpart becomes one replacement character, and a
// truncated well-formed prefix becomes one replacement at the end.
func utf8String(bytes []byte) string {
	if utf8.Valid(bytes) {
		return string(bytes)
	}
	decoded := make([]rune, 0, len(bytes))
	for index := 0; index < len(bytes); {
		lead := bytes[index]
		if lead < utf8.RuneSelf {
			decoded = append(decoded, rune(lead))
			index++
			continue
		}
		length, lower, upper, validLead := utf8Lead(lead)
		if !validLead {
			decoded = append(decoded, utf8.RuneError)
			index++
			continue
		}
		consumed := 1
		complete := true
		for position := 1; position < length; position++ {
			if index+position >= len(bytes) {
				complete = false
				break
			}
			value := bytes[index+position]
			minimum, maximum := byte(0x80), byte(0xBF)
			if position == 1 {
				minimum, maximum = lower, upper
			}
			if value < minimum || value > maximum {
				complete = false
				break
			}
			consumed++
		}
		if complete && consumed == length {
			r, size := utf8.DecodeRune(bytes[index : index+length])
			if r == utf8.RuneError && size <= 1 {
				decoded = append(decoded, utf8.RuneError)
				index++
				continue
			}
			decoded = append(decoded, r)
			index += length
			continue
		}
		// An invalid continuation ends the maximal subpart; a truncated prefix
		// consumes every available byte.
		decoded = append(decoded, utf8.RuneError)
		index += consumed
	}
	return string(decoded)
}

func utf8Lead(lead byte) (length int, lower, upper byte, valid bool) {
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		return 2, 0x80, 0xBF, true
	case lead == 0xE0:
		return 3, 0xA0, 0xBF, true
	case lead >= 0xE1 && lead <= 0xEC:
		return 3, 0x80, 0xBF, true
	case lead == 0xED:
		return 3, 0x80, 0x9F, true
	case lead >= 0xEE && lead <= 0xEF:
		return 3, 0x80, 0xBF, true
	case lead == 0xF0:
		return 4, 0x90, 0xBF, true
	case lead >= 0xF1 && lead <= 0xF3:
		return 4, 0x80, 0xBF, true
	case lead == 0xF4:
		return 4, 0x80, 0x8F, true
	default:
		return 0, 0, 0, false
	}
}
