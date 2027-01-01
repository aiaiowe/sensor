// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"
)

// readingSites are well-known public sites that WebFetch may read where nobody
// can answer a question (Config.ReadingSites). What matters is who can see the
// addresses that were asked for: an address can carry a whole key, however
// harmless it looks, so a site belongs here only if a stranger can't read its
// logs. Some publish how often a page was read, which says far less. Leave out
// a site that fetches an address it is given (a validator, a proxy, a module
// index) or that gives strangers a name of their own under it.
var readingSites = []string{
	// Reference.
	"wikipedia.org", "www.wikipedia.org", "developer.mozilla.org", "www.w3.org", "www.ietf.org", "datatracker.ietf.org", "www.rfc-editor.org", "arxiv.org",
	// Security and law.
	"www.nist.gov", "csrc.nist.gov", "nvd.nist.gov", "nvlpubs.nist.gov", "pages.nist.gov", "www.cve.org", "www.cisa.gov", "owasp.org", "cheatsheetseries.owasp.org",
	"www.ncsc.gov.uk", "www.gov.uk", "www.legislation.gov.uk", "ico.org.uk", "eur-lex.europa.eu",
	// Documentation of software.
	"docs.python.org", "www.python.org", "go.dev", "kubernetes.io", "www.postgresql.org", "docs.docker.com", "nginx.org", "www.openbsd.org", "man.openbsd.org",
	"www.debian.org", "wiki.debian.org", "manpages.debian.org", "docs.aws.amazon.com", "learn.microsoft.com", "cloud.google.com", "docs.cloud.google.com",
	// Written by many people, on a site that keeps its logs to itself.
	"stackoverflow.com", "huggingface.co", "dev.to",
}

var (
	// No login, port, query, escape or backslash, so every reader agrees on
	// the host. What follows # is not sent.
	reReadingURL = regexp.MustCompile(`^https://([a-z0-9.-]+)((?:/[A-Za-z0-9._~+,:()'@-]*)*)(?:#[A-Za-z0-9._:()-]*)?$`)
	// Spelled out: a made-up language would carry data in the name of the
	// host, which DNS and the network see too.
	reWikipedia = regexp.MustCompile(`^(?:ar|bg|ca|cs|cy|da|de|el|en|es|et|eu|fa|fi|fr|ga|gd|gl|he|hi|hr|hu|id|is|it|ja|ko|la|lt|lv|ms|nl|nn|no|pl|pt|ro|ru|simple|sk|sl|sr|sv|th|tr|uk|vi|zh|zh-yue)(?:\.m)?\.wikipedia\.org$`)
	// An article or the front page. A name with a colon can be a page that
	// takes any text, such as a search, and Wikipedia may publish which
	// pages were asked for.
	reArticle   = regexp.MustCompile(`^(?:/|/wiki/[^:/]*(?:/[^:]*)?)?$`)
	reWebInPath = regexp.MustCompile(`(?i)//|https?:|/\.\.?(?:/|$)`)
)

const readingURLMax = 300

// readingAddress reports a page of one of the readingSites.
func readingAddress(address string) bool {
	m := reReadingURL.FindStringSubmatch(address)
	if m == nil || len(address) > readingURLMax || reWebInPath.MatchString(m[2]) {
		return false
	}
	h := m[1]
	if (h == "wikipedia.org" || strings.HasSuffix(h, ".wikipedia.org")) && !reArticle.MatchString(m[2]) {
		return false
	}
	return slices.Contains(readingSites, h) || slices.Contains(readingSites, "www."+h) || slices.Contains(readingSites, strings.TrimPrefix(h, "www.")) || reWikipedia.MatchString(h)
}
