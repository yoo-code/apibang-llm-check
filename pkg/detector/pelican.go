package detector

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const maxPelicanBytes = 1 << 20

var errPelicanImage = errors.New("model did not return a supported safe image")
var dataImagePattern = regexp.MustCompile(`(?i)data:image/(png|jpeg|jpg|webp|gif);base64,([a-z0-9+/=]+)`)
var svgStartPattern = regexp.MustCompile(`<svg(?:\s|/|>)`)
var localReference = regexp.MustCompile(`^#[A-Za-z_][A-Za-z0-9_.:-]*$`)
var localPaint = regexp.MustCompile(`^url\(#[A-Za-z_][A-Za-z0-9_.:-]*\)$`)
var svgElements = wordSet("svg g defs path rect circle ellipse line polyline polygon text tspan linearGradient radialGradient stop clipPath mask use")
var svgAttributes = wordSet("id viewBox width height x y x1 x2 y1 y2 cx cy r rx ry d points fill stroke stroke-width stroke-linecap stroke-linejoin stroke-miterlimit stroke-dasharray stroke-dashoffset fill-rule clip-rule fill-opacity stroke-opacity opacity transform gradientTransform gradientUnits spreadMethod offset stop-color stop-opacity fx fy fr clip-path clipPathUnits mask maskUnits maskContentUnits text-anchor dominant-baseline font-family font-size font-weight font-style dx dy rotate textLength lengthAdjust preserveAspectRatio href")

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, s := range strings.Fields(s) {
		m[s] = true
	}
	return m
}

// sanitizePelican accepts a bounded embedded raster image or a static SVG.
// SVG tokens are rebuilt from an allowlist: no scripts, CSS, foreign HTML,
// event handlers, animations, external resources, DTDs, or processing instructions.
func sanitizePelican(raw string, request Request) (string, error) {
	if len(raw) > maxPelicanBytes {
		return "", errPelicanImage
	}
	if match := dataImagePattern.FindStringSubmatch(raw); match != nil {
		data, err := base64.StdEncoding.DecodeString(match[2])
		if err != nil {
			return "", errPelicanImage
		}
		mime := strings.ToLower(match[1])
		valid := false
		switch mime {
		case "png":
			valid = bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n"))
		case "jpg", "jpeg":
			mime = "jpeg"
			valid = bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff})
		case "gif":
			valid = bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))
		case "webp":
			valid = len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
		}
		if !valid {
			return "", errPelicanImage
		}
		// Reject known credentials even if the provider embeds them in metadata.
		if containsSecret(string(data), request) {
			return "", errPelicanImage
		}
		return "data:image/" + mime + ";base64," + base64.StdEncoding.EncodeToString(data), nil
	}
	start := svgStartPattern.FindStringIndex(raw)
	if start == nil {
		return "", errPelicanImage
	}
	dec := xml.NewDecoder(strings.NewReader(raw[start[0]:]))
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	depth, skip, shapes := 0, 0, 0
	rootClosed := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errPelicanImage
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 128 {
				return "", errPelicanImage
			}
			if skip > 0 {
				skip++
				continue
			}
			if !svgElements[t.Name.Local] || (t.Name.Space != "" && t.Name.Space != "http://www.w3.org/2000/svg") {
				skip = 1
				continue
			}
			if depth == 1 && t.Name.Local != "svg" {
				return "", errPelicanImage
			}
			safe := xml.StartElement{Name: xml.Name{Local: t.Name.Local}}
			if depth == 1 {
				safe.Attr = append(safe.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: "http://www.w3.org/2000/svg"})
			}
			for _, attr := range t.Attr {
				name, value := attr.Name.Local, strings.TrimSpace(attr.Value)
				if !svgAttributes[name] || (attr.Name.Space != "" && !(name == "href" && attr.Name.Space == "http://www.w3.org/1999/xlink")) {
					continue
				}
				if containsSecret(value, request) {
					continue
				}
				if name == "href" && !localReference.MatchString(value) {
					continue
				}
				lower := strings.ToLower(value)
				if strings.ContainsAny(value, "\\<>@") || strings.Contains(lower, "javascript:") || strings.Contains(lower, "data:") || strings.Contains(lower, "http:") || strings.Contains(lower, "https:") {
					continue
				}
				if strings.Contains(lower, "url") && !localPaint.MatchString(value) {
					continue
				}
				safe.Attr = append(safe.Attr, xml.Attr{Name: xml.Name{Local: name}, Value: value})
			}
			if err := enc.EncodeToken(safe); err != nil {
				return "", errPelicanImage
			}
			switch t.Name.Local {
			case "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "text":
				shapes++
			}
		case xml.EndElement:
			if skip > 0 {
				skip--
			} else {
				if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: t.Name.Local}}); err != nil {
					return "", errPelicanImage
				}
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
		case xml.CharData:
			if skip == 0 {
				text := redactImageText(string(t), request)
				if err := enc.EncodeToken(xml.CharData(text)); err != nil {
					return "", errPelicanImage
				}
			}
		case xml.Directive, xml.ProcInst:
			return "", errPelicanImage
		}
		if rootClosed {
			break
		}
	}
	if !rootClosed || shapes == 0 || enc.Flush() != nil {
		return "", errPelicanImage
	}
	return out.String(), nil
}

func imageSecrets(r Request) []string {
	values := []string{r.APIKey, r.BaseURL}
	if u, err := url.Parse(r.BaseURL); err == nil {
		values = append(values, u.Host)
	}
	return values
}
func containsSecret(text string, r Request) bool {
	for _, secret := range imageSecrets(r) {
		if secret != "" && strings.Contains(text, secret) {
			return true
		}
	}
	return false
}
func redactImageText(text string, r Request) string {
	for _, secret := range imageSecrets(r) {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return text
}
