package reality

import (
	"errors"
	"strings"
)

// Static bidirectional domain token dictionary for Wire v4 ECH-Splice.
// Token bytes 0x80..0xFF map to entries 0..len-1. Since valid DNS domain names
// only use ASCII bytes < 0x80, token bytes never collide with literal characters.
var echDomainTokens = [...]string{
	// Long multi-label suffixes & well-known domains (longest-match first preference)
	".googleusercontent.com",
	".googlevideo.com",
	".googleapis.com",
	".githubusercontent.com",
	".cloudfront.net",
	".amazonaws.com",
	".azureedge.net",
	".cloudflare.com",
	".microsoft.com",
	".akamaized.net",
	".discordapp.com",
	".byteoversea.com",
	".steampowered.com",
	".steamstatic.com",
	".doubleclick.net",
	".nflxvideo.net",
	".wikipedia.org",
	".wikimedia.org",
	".instagram.com",
	".anthropic.com",
	".facebook.com",
	".whatsapp.net",
	".telegram.org",
	".youtube.com",
	".windows.net",
	".discord.com",
	".spotify.com",
	".netflix.com",
	".gstatic.com",
	".github.com",
	".google.com",
	".icloud.com",
	".akamai.net",
	".fastly.net",
	".openai.com",
	".reddit.com",
	".office.com",
	".aliyuncs.com",
	".alicdn.com",
	".bilibili.com",
	".taobao.com",
	".bytetos.com",
	".apple.com",
	".yahoo.com",
	".twimg.com",
	".ytimg.com",
	".fbcdn.net",
	".licdn.com",
	".twitch.tv",
	".baidu.com",
	".zhihu.com",
	".hdslb.com",
	".live.com",
	".bing.com",
	".redd.it",
	".scdn.co",
	".163.com",
	".qq.com",
	".jd.com",
	".x.com",

	// High-frequency prefixes
	"accounts.",
	"download.",
	"gateway.",
	"images.",
	"static.",
	"assets.",
	"update.",
	"stream.",
	"media.",
	"video.",
	"cloud.",
	"login.",
	"store.",
	"auth.",
	"edge.",
	"docs.",
	"blog.",
	"mail.",
	"shop.",
	"www.",
	"api.",
	"cdn.",
	"img.",
	"app.",

	// Compound & single TLDs
	".com.cn",
	".com.tw",
	".com.hk",
	".co.uk",
	".co.jp",
	".info",
	".site",
	".club",
	".com",
	".net",
	".org",
	".dev",
	".app",
	".edu",
	".gov",
	".xyz",
	".top",
	".io",
	".cn",
	".co",
	".ai",
	".jp",
	".uk",
	".de",
	".fr",
	".ru",
	".me",
	".tv",
	".cc",
	".ci",

	// Common standalone root words (for subdomains/non-.com TLDs)
	"cloudflare",
	"microsoft",
	"example",
	"httpbin",
	"google",
	"github",
	"amazon",
	"apple",
}

var echDomainTokensByFirst [128][]uint8

func init() {
	if len(echDomainTokens) > 128 {
		panic("echDomainTokens exceeds 128 single-byte token slots")
	}
	for i, tok := range echDomainTokens {
		if len(tok) < 2 {
			panic("echDomainTokens entries must be at least 2 bytes")
		}
		for j := 0; j < len(tok); j++ {
			if tok[j] >= 0x80 {
				panic("echDomainTokens entries must be 7-bit ASCII")
			}
		}
		first := tok[0]
		echDomainTokensByFirst[first] = append(echDomainTokensByFirst[first], uint8(i))
	}
}

// encodeDomainTokenized encodes an ASCII domain using single-byte tokens 0x80..0xFF.
// Returns (encoded, true) only when domain is pure 7-bit ASCII and encoding strictly shrinks it.
func encodeDomainTokenized(domain string) ([]byte, bool) {
	if len(domain) < 3 || len(domain) > 255 {
		return nil, false
	}
	for i := 0; i < len(domain); i++ {
		if domain[i] >= 0x80 {
			return nil, false
		}
	}

	out := make([]byte, 0, len(domain))
	for i := 0; i < len(domain); {
		b := domain[i]
		bestIdx := -1
		bestLen := 1
		for _, tid := range echDomainTokensByFirst[b] {
			tok := echDomainTokens[tid]
			if len(tok) > bestLen && i+len(tok) <= len(domain) && strings.HasPrefix(domain[i:], tok) {
				bestIdx = int(tid)
				bestLen = len(tok)
			}
		}
		if bestIdx >= 0 {
			out = append(out, byte(0x80+bestIdx))
			i += bestLen
		} else {
			out = append(out, b)
			i++
		}
	}
	if len(out) >= len(domain) {
		return nil, false
	}
	return out, true
}

// decodeDomainTokenized decodes a tokenized Wire v4 domain back to an ASCII domain string.
func decodeDomainTokenized(enc []byte) (string, error) {
	if len(enc) == 0 {
		return "", errors.New("empty tokenized domain")
	}
	var b strings.Builder
	b.Grow(len(enc) * 2)
	for _, c := range enc {
		if c < 0x80 {
			if b.Len()+1 > 255 {
				return "", errors.New("decoded tokenized domain exceeds 255 bytes")
			}
			b.WriteByte(c)
			continue
		}
		idx := int(c - 0x80)
		if idx >= len(echDomainTokens) {
			return "", errors.New("unknown Wire v4 domain token")
		}
		tok := echDomainTokens[idx]
		if b.Len()+len(tok) > 255 {
			return "", errors.New("decoded tokenized domain exceeds 255 bytes")
		}
		b.WriteString(tok)
	}
	return b.String(), nil
}
