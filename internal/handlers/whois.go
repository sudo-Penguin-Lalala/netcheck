package handlers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

const (
	maxWhoisBytes = 512 * 1024
	whoisTimeout  = 8 * time.Second
)

var (
	errRDAPNotFound        = errors.New("rdap domain not found")
	errWhoisTLDRateLimited = errors.New("whois port 43 rate limit exceeded")
)

type WhoisResult struct {
	Registrar   *string  `json:"registrar"`
	Created     *string  `json:"created"`
	Expires     *string  `json:"expires"`
	Nameservers []string `json:"nameservers"`
	Raw         string   `json:"raw"`
}

var (
	whoisCache        = expirable.NewLRU[string, WhoisResult](256, nil, 12*time.Hour)
	whoisNegCache     = expirable.NewLRU[string, WhoisResult](256, nil, 5*time.Minute)
	whoisGroup        singleflight.Group
	tldLimiterLRU     = expirable.NewLRU[string, *rate.Limiter](500, nil, 10*time.Minute)
	tldLimiterMu      sync.Mutex
	ianaPort43Limiter = rate.NewLimiter(rate.Limit(2), 5)
	ianaReferralCache = expirable.NewLRU[string, ianaReferralEntry](512, nil, 24*time.Hour)
)

type ianaReferralEntry struct {
	server string
	raw    string
}

func isRawWhoisDisabled() bool {
	v := strings.TrimSpace(os.Getenv("DISABLE_RAW_WHOIS"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func getTLDPort43Limiter(tld string) *rate.Limiter {
	tldLimiterMu.Lock()
	defer tldLimiterMu.Unlock()

	lim, ok := tldLimiterLRU.Get(tld)
	if ok {
		return lim
	}
	lim = rate.NewLimiter(rate.Limit(2), 5)
	tldLimiterLRU.Add(tld, lim)
	return lim
}

func isNoMatchResult(res *WhoisResult) bool {
	if res == nil {
		return false
	}
	if res.Registrar != nil || res.Created != nil || res.Expires != nil || len(res.Nameservers) > 0 {
		return false
	}
	lower := strings.ToLower(res.Raw)
	indicators := []string{
		"no match",
		"not found",
		"no data found",
		"no entries found",
		"domain not found",
		"status: free",
		"status: available",
		"domain unknown",
		"object does not exist",
		"no information available",
		"is not registered",
		"returned 0 objects",
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}

func WhoisHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Target string `json:"target"`
		Host   string `json:"host"`
		Domain string `json:"domain"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = strings.TrimSpace(req.Host)
	}
	if target == "" {
		target = strings.TrimSpace(req.Domain)
	}
	target = strings.ToLower(strings.TrimRight(target, "."))

	if _, ok := engine.ParseLooseIPv4(target); ok || !strings.Contains(target, ".") || !isValidHostname(target) {
		JSONError(w, http.StatusBadRequest, "Invalid domain name: WHOIS requires a valid FQDN (e.g. example.com)")
		return
	}
	if engine.GetTargetPolicy() != engine.PolicyUnrestricted && engine.HasInternalDNSSuffix(target) {
		HandleError(w, engine.ErrRestrictedIP)
		return
	}

	if cached, ok := whoisCache.Get(target); ok {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(cached)
		return
	}
	if negCached, ok := whoisNegCache.Get(target); ok {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(negCached)
		return
	}

	baseCtx := context.WithoutCancel(r.Context())
	resultVal, err, _ := whoisGroup.Do(target, func() (any, error) {
		if cached, ok := whoisCache.Get(target); ok {
			return cached, nil
		}
		if negCached, ok := whoisNegCache.Get(target); ok {
			return negCached, nil
		}

		rdapCtx, rdapCancel := context.WithTimeout(baseCtx, 5*time.Second)
		res, rdapErr := queryRDAP(rdapCtx, target)
		rdapCancel()
		if rdapErr == nil && res != nil {
			if isNoMatchResult(res) {
				whoisNegCache.Add(target, *res)
			} else {
				whoisCache.Add(target, *res)
			}
			return *res, nil
		}

		if isRawWhoisDisabled() {
			if errors.Is(rdapErr, errRDAPNotFound) {
				notFoundRes := WhoisResult{
					Nameservers: []string{},
					Raw:         fmt.Sprintf("Domain not found (RDAP 404): %s is not registered or has no RDAP record.", target),
				}
				whoisNegCache.Add(target, notFoundRes)
				return notFoundRes, nil
			}
			if rdapErr != nil {
				return nil, fmt.Errorf("rdap failed and raw whois is disabled: %w", rdapErr)
			}
			return nil, errors.New("unable to retrieve RDAP records for target domain (raw whois disabled)")
		}

		rawCtx, rawCancel := context.WithTimeout(baseCtx, 7*time.Second)
		res, rawErr := queryRawWhois(rawCtx, target)
		rawCancel()
		if rawErr == nil && res != nil {
			if isNoMatchResult(res) {
				whoisNegCache.Add(target, *res)
			} else {
				whoisCache.Add(target, *res)
			}
			return *res, nil
		}

		if rawErr != nil {
			return nil, fmt.Errorf("whois failed: %w", rawErr)
		}
		if rdapErr != nil {
			return nil, fmt.Errorf("rdap failed: %w", rdapErr)
		}

		return nil, errors.New("unable to retrieve WHOIS or RDAP records for target domain")
	})

	if err != nil {
		if errors.Is(err, errWhoisTLDRateLimited) {
			JSONError(w, http.StatusTooManyRequests, "WHOIS rate limit exceeded; try again in a few seconds")
			return
		}
		HandleError(w, err)
		return
	}

	res, ok := resultVal.(WhoisResult)
	if !ok {
		JSONError(w, http.StatusInternalServerError, "Internal error processing WHOIS result")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(res)
}

func getRDAPURL(target string) string {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("RDAP_BASE_URL")), "/")
	if base == "" {
		base = "https://rdap.org"
	}
	return fmt.Sprintf("%s/domain/%s", base, target)
}

func queryRDAP(ctx context.Context, target string) (*WhoisResult, error) {
	url := getRDAPURL(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")

	resp, err := engine.GetHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, errRDAPNotFound
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("rdap returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxWhoisBytes))
	if err != nil {
		return nil, err
	}

	var data struct {
		Entities []struct {
			Roles      []string `json:"roles"`
			Handle     string   `json:"handle"`
			VcardArray []any    `json:"vcardArray"`
		} `json:"entities"`
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Nameservers []struct {
			LdhName string `json:"ldhName"`
		} `json:"nameservers"`
	}

	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return nil, err
	}

	var registrar *string
	for _, ent := range data.Entities {
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				name := extractVcardFN(ent.VcardArray)
				if name != "" {
					registrar = &name
				} else if ent.Handle != "" {
					registrar = &ent.Handle
				}
				break
			}
		}
		if registrar != nil {
			break
		}
	}

	var created, expires *string
	for _, ev := range data.Events {
		switch ev.Action {
		case "registration":
			d := ev.Date
			created = &d
		case "expiration":
			d := ev.Date
			expires = &d
		}
	}

	nameservers := []string{}
	for _, ns := range data.Nameservers {
		if ns.LdhName != "" {
			nameservers = append(nameservers, strings.TrimSuffix(ns.LdhName, "."))
		}
	}

	if registrar == nil && created == nil && expires == nil && len(nameservers) == 0 {
		return nil, errors.New("empty rdap record")
	}

	if len(bodyBytes) <= 32*1024 {
		var prettyBuf bytes.Buffer
		if err := json.Indent(&prettyBuf, bodyBytes, "", "  "); err == nil && prettyBuf.Len() <= maxWhoisBytes {
			bodyBytes = prettyBuf.Bytes()
		}
	}

	return &WhoisResult{
		Registrar:   registrar,
		Created:     created,
		Expires:     expires,
		Nameservers: nameservers,
		Raw:         engine.TruncateUTF8(string(bodyBytes), 64*1024),
	}, nil
}

func extractVcardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	items, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, item := range items {
		entry, ok := item.([]any)
		if ok && len(entry) >= 4 {
			if tag, ok := entry[0].(string); ok && tag == "fn" {
				if val, ok := entry[3].(string); ok {
					return val
				}
			}
		}
	}
	return ""
}

func queryRawWhois(ctx context.Context, domain string) (*WhoisResult, error) {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return nil, errors.New("invalid domain for tld referral")
	}
	tld := strings.ToLower(parts[len(parts)-1])

	lim := getTLDPort43Limiter(tld)
	if err := lim.Wait(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, fmt.Errorf("port 43 rate limit on TLD .%s canceled: %w", tld, err)
		}
		return nil, fmt.Errorf("%w: port 43 rate limit on TLD .%s: %v", errWhoisTLDRateLimited, tld, err)
	}

	ianaServer := strings.TrimSpace(os.Getenv("IANA_WHOIS_SERVER"))
	if ianaServer == "" {
		ianaServer = "whois.iana.org"
	}

	refCacheKey := ianaServer + "\x00" + tld
	var ianaRaw, referralServer string
	if cachedRef, ok := ianaReferralCache.Get(refCacheKey); ok {
		ianaRaw = cachedRef.raw
		referralServer = cachedRef.server
	} else {
		if err := ianaPort43Limiter.Wait(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, fmt.Errorf("iana port 43 rate limit canceled: %w", err)
			}
			return nil, fmt.Errorf("%w: iana port 43 rate limit: %v", errWhoisTLDRateLimited, err)
		}
		var err error
		ianaRaw, err = sendWhoisTCP(ctx, ianaServer, tld)
		if err != nil {
			return nil, fmt.Errorf("iana query failed: %w", err)
		}
		referralServer = findWhoisField(ianaRaw, "refer", "whois")
		ianaReferralCache.Add(refCacheKey, ianaReferralEntry{
			server: referralServer,
			raw:    engine.TruncateUTF8(ianaRaw, 16*1024),
		})
	}
	serverRaw := ianaRaw
	if referralServer != "" {
		refRaw, err := sendWhoisTCP(ctx, referralServer, domain)
		if err != nil {
			return nil, fmt.Errorf("referral query failed: %w", err)
		}
		serverRaw = refRaw
	}

	reg := findWhoisField(serverRaw, "registrar", "sponsoring registrar", "registrar name", "organisation")
	var registrar *string
	if reg != "" {
		registrar = &reg
	}

	cre := findWhoisField(serverRaw, "created", "creation date", "registered", "registered on", "domain registered", "created on")
	var created *string
	if cre != "" {
		created = &cre
	}

	exp := findWhoisField(serverRaw, "expires", "expiration date", "expiry date", "registry expiry date", "registrar registration expiration date", "expires on")
	var expires *string
	if exp != "" {
		expires = &exp
	}

	nameservers := parseWhoisNameservers(serverRaw)
	res := &WhoisResult{
		Registrar:   registrar,
		Created:     created,
		Expires:     expires,
		Nameservers: nameservers,
		Raw:         serverRaw,
	}
	if registrar == nil && created == nil && expires == nil && len(nameservers) == 0 && !isNoMatchResult(res) {
		return nil, errors.New("unstructured or rate-limited whois response")
	}

	res.Raw = engine.TruncateUTF8(res.Raw, 64*1024)
	return res, nil
}

var isAllowedWhoisPort = func(port string) bool {
	return port == "43"
}

func sendWhoisTCP(ctx context.Context, server, query string) (string, error) {
	server = strings.TrimSpace(strings.TrimRight(server, "."))
	if server == "" {
		return "", errors.New("empty whois server")
	}

	host := server
	port := "43"
	if h, p, err := net.SplitHostPort(server); err == nil {
		host = h
		port = p
	}
	if !isAllowedWhoisPort(port) {
		return "", fmt.Errorf("whois referral port %q rejected: only port 43 allowed", port)
	}

	dialCtx, cancel := context.WithTimeout(ctx, whoisTimeout)
	defer cancel()

	conn, err := engine.SSRFDialContextWithPolicy(dialCtx, "tcp", net.JoinHostPort(host, port), engine.UpstreamPolicy())
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopWatch()

	_ = conn.SetDeadline(time.Now().Add(whoisTimeout))

	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}

	out, err := io.ReadAll(io.LimitReader(conn, maxWhoisBytes))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}

	return string(out), nil
}

func findWhoisField(text string, keys ...string) string {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	keyMap := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		keyMap[strings.ToLower(k)] = struct{}{}
	}

	for scanner.Scan() {
		line := scanner.Text()
		if before, after, ok := strings.Cut(line, ":"); ok {
			k := strings.ToLower(strings.TrimSpace(before))
			if _, ok := keyMap[k]; ok {
				val := strings.TrimSpace(after)
				if val != "" {
					return val
				}
			}
		}
	}
	return ""
}

func parseWhoisNameservers(text string) []string {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	targetKeys := map[string]struct{}{
		"name server": {}, "nserver": {}, "nameserver": {}, "name servers": {}, "dns": {},
	}

	seen := make(map[string]struct{})
	list := []string{}

	for scanner.Scan() {
		line := scanner.Text()
		if before, after, ok := strings.Cut(line, ":"); ok {
			k := strings.ToLower(strings.TrimSpace(before))
			if _, ok := targetKeys[k]; ok {
				fields := strings.Fields(after)
				if len(fields) > 0 {
					ns := strings.ToLower(strings.TrimSuffix(fields[0], "."))
					if _, exists := seen[ns]; !exists && isValidHostOrIP(ns) {
						seen[ns] = struct{}{}
						list = append(list, ns)
					}
				}
			}
		}
	}
	return list
}
