package inference

import "strings"

const (
	thinkOpenTag  = "<think>"
	thinkCloseTag = "</think>"
)

// thinkTagSplitter separates inline <think>...</think> blocks from visible
// content across arbitrary streaming chunk boundaries.
type thinkTagSplitter struct {
	inThink bool
	pending string
}

func (s *thinkTagSplitter) Feed(chunk string) (content, reasoning string) {
	if chunk == "" {
		return "", ""
	}
	s.pending += chunk
	var cBuf, rBuf strings.Builder

	for s.pending != "" {
		if !s.inThink {
			idx := strings.Index(s.pending, thinkOpenTag)
			if idx >= 0 {
				cBuf.WriteString(s.pending[:idx])
				s.pending = s.pending[idx+len(thinkOpenTag):]
				s.inThink = true
				continue
			}
			hold := partialTagSuffixLen(s.pending, thinkOpenTag)
			cBuf.WriteString(s.pending[:len(s.pending)-hold])
			if hold > 0 {
				s.pending = strings.Clone(s.pending[len(s.pending)-hold:])
			} else {
				s.pending = ""
			}
			break
		}

		idx := strings.Index(s.pending, thinkCloseTag)
		if idx >= 0 {
			rBuf.WriteString(s.pending[:idx])
			s.pending = s.pending[idx+len(thinkCloseTag):]
			s.inThink = false
			continue
		}
		hold := partialTagSuffixLen(s.pending, thinkCloseTag)
		rBuf.WriteString(s.pending[:len(s.pending)-hold])
		if hold > 0 {
			s.pending = strings.Clone(s.pending[len(s.pending)-hold:])
		} else {
			s.pending = ""
		}
		break
	}
	return cBuf.String(), rBuf.String()
}

func (s *thinkTagSplitter) Flush() (content, reasoning string) {
	rem := s.pending
	s.pending = ""
	if s.inThink {
		return "", rem
	}
	return rem, ""
}

// StripThinkTags removes inline <think>...</think> blocks (including an
// unclosed trailing <think>) using the same splitter as SSE streaming.
func StripThinkTags(s string) string {
	if !strings.Contains(s, thinkOpenTag) {
		return s
	}
	var sp thinkTagSplitter
	vis, _ := sp.Feed(s)
	tail, _ := sp.Flush()
	return strings.TrimSpace(vis + tail)
}

func partialTagSuffixLen(s, tag string) int {
	maxLen := min(len(s), len(tag)-1)
	for n := maxLen; n > 0; n-- {
		if strings.HasSuffix(s, tag[:n]) {
			return n
		}
	}
	return 0
}
