#the content of every page. S = step, G = guard (exit to the right), D = multi way decision,
#B = start of a file band. numbers are from the current dataset and models.
from wf_engine import S, G, D, B

GREEN, BLUE, ORANGE, RED, YELLOW, SKY, VIOLET, CALLC = (
    "#f0fdf4", "#eff6ff", "#fff7ed", "#fef2f2", "#fefce8", "#f0f9ff", "#f5f3ff", "#faf5ff")


# ======================================================================================
# PART A: data collection
# ======================================================================================
def part_a():
    return ("PART A  |  Data collection and data types",
            "where every URL and every helper file comes from, before any feature exists", [
        B("(shell) curl", "download scripts, run by hand", GREEN),
        S("START: we need labelled URLs", ["label 1 = phishing, label 0 = legitimate", "plus a few helper files (brand icons)"], kind="start"),
        S("Download the OpenPhish feed", ["curl -sL https://openphish.com/feed.txt -o data/openphish.txt",
            "type: plain text, one URL per line", "300 live phishing URLs (the free feed is capped at about 300)"],
          fn="data/openphish.txt", kind="data",
          note="Phishing source used for TRAINING. Real URLs reported by the security community, nothing synthetic. PhishTank (named in the proposal) was not used: OpenPhish is a plain text file with no key or sign-up, one feed was enough for a prototype. Weakness: one source, one time window, and 300 URLs sit on only about 94 registered domains (pages.dev alone has 88)."),
        S("Download a second, later OpenPhish feed", ["same command, saved under another name", "300 URLs, none of them used in training"],
          fn="data/openphish_fresh.txt", kind="data",
          note="Used ONLY for validation (validate_holdout.py, list_flagged.py). Keeping it separate is what lets us say 'tested on data the model never saw'. 182 of its 300 URLs are on domains that also appear in training (pages.dev etc.), so it is not a fully unseen-domain test."),
        S("Download Tranco top-1M list", ["curl https://tranco-list.eu/top-1m.csv.zip, then unzip",
            "type: CSV with two columns: rank, domain (1,000,000 rows, 22 MB)"],
          fn="data/top-1m.csv", kind="data",
          note="Tranco is a research-grade ranking of popular sites. Everything in it is treated as LEGITIMATE. Used three ways: sample bare homepages, pick domains to crawl, and (in the backend) the known-sites allowlist. Bias to remember: all legit rows are famous and old by construction."),

        B("src/curated_legit_urls.py", "hand written list, no code logic", GREEN),
        S("LOGIN_URLS: 51 real login pages", ["e.g. accounts.google.com/signin, www.amazon.com/ap/signin, my.chase.com/",
            "type: python list of URL strings"], fn="LOGIN_URLS", kind="data",
          note="Added in the first bias fix. Phishing URLs nearly all have a path like /login.php while Tranco gives bare homepages, so the first model just learned 'has a path = phishing' and scored 100%. Real login pages with paths break that shortcut. Side effect: they contain login words, so suspicious_word_count ended up pointing the wrong way."),

        B("src/brand_favicons.py", "run once: python src/brand_favicons.py", GREEN),
        S("Loop over the 21 brands in BRANDS", ["BRANDS = {name: [the brand's real domains]} e.g. paypal, google, amazon (13 regional domains), steam, roblox ..."],
          fn="main()", note="Needed later by the favicon_brand_match feature: 'this page wears a famous brand's icon but is not on that brand's domains'. Amazon regional domains and steamcommunity.com were added after real legit pages caused 5 false positives."),
        S("download_icon(brand)", ["GET the brand homepage (class-project User-Agent)", "BeautifulSoup finds <link rel=icon>, fallback to /favicon.ico"],
          fn="download_icon()", kind="ext"),
        S("image_hash(raw bytes)", ["open with Pillow, convert to RGBA", "paste on a WHITE background (transparent pixels would turn black)", "imagehash.phash() = 64-bit perceptual hash"],
          fn="image_hash()",
          note="A perceptual hash changes a little when the picture changes a little (resize, recolour) so near-identical icons give hashes a few bits apart. Same brand: within 8 bits (Hamming distance). Different brands: 20 or more bits apart. MATCH_DISTANCE = 8."),
        D("Icon found and readable?", [
            ("Yes", [S("store brand -> {domains, hash}")]),
            ("No", [S("skip this brand", ["Dropbox and Discord failed"], kind="sus")])],
          note="19 of 21 brands end up in the database."),
        S("Write the brand hash database", ["19 brands"], fn="data/brand_favicons.json", kind="data"),

        B("src/collect_legit_urls.py", "run: PYTHONPATH=src python src/collect_legit_urls.py both", GREEN),
        S("Pick domains from Tranco by rank", ["TRAIN: ranks 1 to 1999, shuffle (seed 11), take 450 domains",
            "VALIDATION: ranks 2000 to 20000, 450 domains", "the two sets share no site"], fn="collect() / domains_in_rank()",
          note="Why crawl at all: the legit class used to be bare domains (https://google.com) while real browsing gives https://www.google.com/search?q=... with www, paths and long queries. The model learned 'looks like normal browsing = phishing' and the extension flagged everything. Real URLs from real sites fix that. Training and validation use different rank bands so they never share a site."),
        S("crawl_site(domain) on 16 threads", ["GET https://domain/ , 8 s timeout, research User-Agent"], fn="crawl_site()", kind="ext"),
        D("Site usable?", [
            ("Error / status not 200 / not HTML", [S("skip site", kind="sus")]),
            ("Redirected to another registered domain", [S("skip site", ["redirects can lead anywhere"], kind="sus")]),
            ("OK", [S("parse links")])],
          note="Only popular legit sites are fetched, with a normal HTTP client. Roughly 60 percent answer; many block bots."),
        S("Parse <a href> links (LinkParser)", ["urljoin to absolute", "keep same registered domain only", "drop bare '/' without a query", "drop URLs longer than 300 chars, dedupe", "shuffle with the domain as seed, keep 3"],
          fn="LinkParser / crawl_site()"),
        S("Keep: the homepage URL AS A BROWSER LANDS ON IT, plus up to 3 real internal links", ["e.g. https://www.docker.com/products/gordon/ , https://www.va.gov/my-va/forms"], kind="ok"),
        S("Write the two URL lists", ["train: 596 URLs   validation: 727 URLs"], fn="data/legit_crawled_train.txt\ndata/legit_crawled_val.txt", kind="data"),

        B("DATA TYPES SUMMARY", "what exists after Part A", YELLOW),
        S("Inventory of raw data", [
            "phishing URLs: 300 (training) + 300 (validation), text",
            "legit URLs: 51 curated + 596 crawled (train) + 727 crawled (validation) + Tranco list, text/CSV",
            "brand icon hashes: 19 brands, JSON",
            "no feature has been computed yet: everything so far is raw strings",
            "NEVER opened in a browser: the phishing URLs are only ever text until the sandbox loads them"], kind="data"),
        S("CONTINUES: Part B (dataset build and preprocessing)", kind="jump"),
    ])


# ======================================================================================
# PART B: dataset build and preprocessing
# ======================================================================================
def part_b():
    return ("PART B  |  Dataset build and preprocessing",
            "python src/build_dataset.py : every operation applied to each URL, with the jumps into other files",
            [
        B("src/build_dataset.py", "main()", BLUE),
        S("START: python src/build_dataset.py", kind="start"),
        S("load_phishing_urls()", ["read data/openphish.txt, strip blank lines", "300 URLs (label 1 later)"], fn="load_phishing_urls()", kind="data"),
        S("load_legit_urls()", [
            "1. list(LOGIN_URLS): 51 curated login pages",
            "2. read legit_crawled_train.txt, shuffle (seed 42), take N_CRAWLED = 300",
            "3. bare Tranco homepages: read first 500 domains, random.seed(42), sample N_BARE = 100, make https://domain",
            "4. dedupe in order (dict.fromkeys)  =>  451 legit URLs"], fn="load_legit_urls()",
          note="Legit (451) is bigger than phishing (300) because the feed is capped. train.py compensates with class_weight='balanced'. Mix on purpose: login pages and crawled pages have paths, www and queries like real browsing; bare homepages are what people type."),
        S("prefetch_domain_ages(phishing + legit)", ["warm the WHOIS cache in parallel before the loop"], fn="prefetch_domain_ages()", kind="call"),

        B("src/features.py", "called from build_dataset.py", CALLC, call=True),
        S("todo = registered domains not yet in the cache", ["registered_domain() = tldextract domain + suffix, e.g. secure.login.paypal.com -> paypal.com"], fn="prefetch_domain_ages()"),
        S("ThreadPool, 6 workers: _lookup_and_cache(domain)", ["each lookup is 1 to 2 s of network waiting, 6 workers keep WHOIS servers happy"], fn="_lookup_and_cache()"),
        S("python-whois query, creation_date", ["several dates: take the earliest, drop tzinfo, day precision"], fn="_query_creation_date()", kind="ext"),
        D("WHOIS outcome", [
            ("ok", [S("cache {status ok, created date}", kind="data")]),
            ("no_date / unknown TLD", [S("cache {no_date, null}", kind="data")]),
            ("not_found", [S("cache {not_found, null}", kind="data")]),
            ("error (timeout, rate limit)", [S("NOT cached", ["transient, would poison the domain forever"], kind="sus")])],
          note="The cache stores the creation DATE, never the age: an age saved today is wrong tomorrow. Written atomically (temp file then rename) to data/whois_cache.json. Result: 338 of 382 original domains had a date; all .dev/.app answered no_date."),
        S("RETURN Counter of outcomes", kind="ret"),

        B("src/build_dataset.py", "back in main()", BLUE),
        S("prefetch_content(phishing + legit)", ["load every page in the sandbox, in parallel"], fn="prefetch_content()", kind="call"),

        B("src/content_features.py", "called from build_dataset.py (detail in Part C)", CALLC, call=True),
        S("todo = URLs not in data/content_cache.json", ["4 workers, every URL is its own container"], fn="prefetch_content()"),
        S("_fetch_and_cache(url) -> _fetch(url) -> run_sandbox(url)", ["see Part C for every step inside the sandbox"], fn="_fetch_and_cache()", kind="call"),
        S("features_from_page(...) or NO_CONTENT", ["5 values per URL: form_action_mismatch, favicon_brand_match, external_resource_ratio, has_password_field, fetch_ok"], fn="features_from_page()"),
        S("save cache every 25 URLs and at the end", ["data/content_cache.json stores the computed features and the error text"], fn="_save_cache()", kind="data",
          note="Result: 290 of 751 pages loaded (88 of 300 phishing, 202 of 451 legit). Most phishing pages are dead by the time we fetch (takedowns) or block the headless browser. If this is lopsided, 'dead page' becomes a shortcut for 'phishing', which is why fetch_ok is never used as a feature."),
        S("RETURN Counter of fetch_ok", kind="ret"),

        B("src/build_dataset.py", "per-URL loop: first all phishing (label 1), then all legit (label 0)", BLUE),
        S("for url in phishing, then for url in legit", ["three calls per URL, then one row is appended"], fn="main() loop"),
        S("extract_url_features(url)", ["13 URL features"], fn="extract_url_features()", kind="call"),

        B("src/features.py", "called from build_dataset.py, runs on every URL", CALLC, call=True),
        D("URL ends with '/', path is exactly '/', and no ? or # ?",
          [("Yes", [S("drop the trailing slash")]), ("No", [S("keep the URL as it is")])],
          fn="extract_url_features()",
          note="Step 1, normalisation. Browsers always send https://site.com/ with the slash but the Tranco rows had none, so the model learned 'path is / = phishing' and flagged normal homepages. Now both spellings give identical features."),
        S("Remove a leading 'www.' (regex, case-insensitive)", ["https://www.x.com -> https://x.com"], fn="re.sub(^scheme://www.)",
          note="www is on every big site and is not a real subdomain, but it counted as one: 12 percent of training legit URLs had it against most browser URLs. Without this fix www.baturaglobal.com looked suspicious. www.www.evil.com keeps one real subdomain."),
        S("Parse the URL", ["urlparse(url), adding http:// if there is no scheme", "tldextract -> subdomain, domain, suffix; host = netloc",
            "full_domain = subdomain.domain.suffix", "no_query = url cut at '?' and '#' ; path_only = parsed.path"], fn="urlparse / tldextract",
          note="tldextract uses the public suffix list, so co.uk, pages.dev and github.io are understood as suffixes, not guessed from dots. The query is left out of length, dots and path because legit sites have long tracking queries (a Google search URL is 152 chars) and the model read length as phishing. Suspicious words are still searched in the FULL url."),
        S("Feature 1-3: url_length, num_dots, num_hyphens", ["url_length = len(no_query)", "num_dots = no_query.count('.')", "num_hyphens = url.count('-')"], fn="features['url_length' ...]"),
        S("Feature 4: num_subdomains", ["0 if no subdomain, else number of dot-separated labels in it", "a.b.example.com -> 2"], fn="features['num_subdomains']",
          note="Top SHAP feature after num_dots: phishing hosted on throw-away subdomains scores high."),
        S("Feature 5-7: has_ip_host, has_at_symbol, is_shortener", ["has_ip_host: host matches a.b.c.d (regex)",
            "has_at_symbol: '@' anywhere (the browser ignores everything before @, used to hide the real host)",
            "is_shortener: full_domain in {bit.ly, tinyurl.com, t.co, goo.gl, ow.ly, is.gd, buff.ly, adf.ly, shorte.st}"], fn="features[...]",
          note="These three are almost never 1 in this data (importance about 0). Kept because the proposal lists them and they cost nothing."),
        S("Feature 8: suspicious_word_count", ["count of these words found in the lower-cased URL: secure, account, verify, login, signin, update, confirm, bank, wallet, password, ebay, paypal"], fn="features['suspicious_word_count']",
          note="Known flaw: it points the WRONG way (more words = more legit) because the curated legit login pages contain login words while most phishing URLs do not. Found with SHAP. Importance is small (0.007)."),
        S("Feature 9: brand_edit_distance", ["min over 15 brand names of levenshtein(domain, brand)", "99 if the domain is empty"], fn="min_brand_distance()", kind="call"),

        B("src/features.py", "levenshtein(a, b)  (a function that calls no other file)", CALLC, call=True),
        D("Quick exits", [("a == b", [S("return 0")]), ("a empty", [S("return len(b)")]), ("b empty", [S("return len(a)")]), ("otherwise", [S("DP table")])]),
        S("Dynamic programming, keeping only the previous row", ["cur[j] = min( prev[j] + 1  (delete),  cur[j-1] + 1  (insert),  prev[j-1] + (ca != cb)  (substitute) )", "answer = last cell of the last row"], fn="levenshtein()",
          note="Edit distance = fewest single-character inserts, deletes or substitutions to turn one string into the other. paypa1 -> paypal is 1. Hamming distance is the same idea with substitutions only, equal lengths (used for favicon hashes). Weakness: it compares the whole domain LABEL, so paypal-secure-login is far from paypal (distance 13) and the typosquat is missed."),
        S("RETURN the distance (smallest over all brands)", kind="ret"),

        B("src/features.py", "extract_url_features() continues", CALLC, call=True),
        S("Feature 10: suspicious_tld", ["1 if the suffix is one of xyz, top, tk, club, info, online, site"], fn="features['suspicious_tld']"),
        S("Feature 11: domain_entropy", ["shannon_entropy(domain)  = -sum( p(c) * log2 p(c) ) over the characters c of the domain"], fn="shannon_entropy()",
          note="Randomness of the domain name. facebook reuses letters (low), a generated name like xk3j9qpl is higher. Worked example: 'google' has characters g,o,o,g,l,e: p(g)=2/6, p(o)=2/6, p(l)=1/6, p(e)=1/6, H about 1.92 bits."),
        S("Feature 12-13: path_length, uses_https", ["path_length = len(parsed.path) (query excluded)", "uses_https = 1 if the scheme is https"], fn="features['path_length']"),
        S("RETURN dict with the 13 features", kind="ret"),

        B("src/build_dataset.py", "back in the loop", BLUE),
        S("extract_domain_age_days(url)", ["called for the dataset column only, the models do NOT use it"], fn="extract_domain_age_days()", kind="call"),

        B("src/features.py", "called from build_dataset.py", CALLC, call=True),
        G("registered domain empty?", [S("return -1 to the caller", kind="end")], yes="No", fn="extract_domain_age_days()"),
        D("domain in the WHOIS cache?", [
            ("Yes", []),
            ("No (cache miss)", [S("_lookup_and_cache() now", ["on 'error' return -1", "else save the cache"], kind="ext")])]),
        D("created date", [("None", [S("return -1 (unknown)")]), ("a date", [S("age = today - created, never negative")])],
          note="-1 means unknown. Dropped from the models: no gain on unseen domains (grouped CV), its biggest effect came from 'unknown' which mostly meant .dev/.app hosting, shared hosts return the platform's age, and the legit class is old by construction."),
        S("RETURN days or -1", kind="ret"),

        B("src/build_dataset.py", "back in the loop", BLUE),
        S("fetch_content_features(url)", ["returns the cached values, the cache was filled above"], fn="fetch_content_features()", kind="call"),
        S("RETURN 5 content values (from content_cache.json)", kind="ret"),
        S("Append one row", ["13 url features + domain_age_days + 4 content features + fetch_ok + url + label"], fn="rows.append(feats)"),
        S("After the loop: pandas DataFrame -> CSV", ["751 rows x 21 columns, label 1 = 300, label 0 = 451"], fn="data/dataset.csv", kind="data"),
        S("Print health checks", ["unknown ages per class (149 phishing vs 28 legit)", "pages loaded per class (88 vs 202)", "so lopsided shortcuts are visible every build"], fn="main() end"),
        S("DONE: dataset.csv ready for training", kind="done"),
        S("CONTINUES: Part C (what happens inside the sandbox) then Part D (training)", kind="jump"),
    ])


# ======================================================================================
# PART C: sandbox
# ======================================================================================
def part_c():
    return ("PART C  |  Sandboxed page fetch and content features",
            "the only place a real phishing page is ever opened: host side checks, the Docker container, and the way back",
            [
        B("src/content_features.py", "host side, run_sandbox(url)", ORANGE),
        S("START: need content features for one URL", ["called from prefetch_content() while building, or classify.py --deep, or the backend /scan/deep"], kind="start"),
        S("_fetch(url) -> run_sandbox(url, allow_private=False)", fn="_fetch() / run_sandbox()"),
        G("scheme is http/https and a hostname exists?",
          [S("return {ok False, error 'bad url'}", kind="err"), S("goes to NO_CONTENT (all zeros, fetch_ok 0)", kind="end")], yes="Yes", fn="run_sandbox()"),
        S("Build the host map: the host AND its www / non-www twin", ["resolve(h) for each: socket.getaddrinfo(IPv4 only)", "keep ONLY addresses where ipaddress.ip_address(ip).is_global"], fn="resolve()",
          note="SSRF guard. A phishing URL could point at 127.0.0.1, 192.168.x.x or a cloud metadata IP to make our sandbox probe our own network. is_global drops loopback, private, link-local and similar ranges. The container gets NO DNS: the host resolves and passes the IPs in. The www twin is allowed because apex -> www is the most common redirect; any other redirect stays blocked."),
        G("the host itself resolved to at least one public IP?",
          [S("return {ok False, error 'no public ip'}", ["the container is NEVER started"], kind="err"), S("NO_CONTENT", kind="end")], yes="Yes", fn="run_sandbox()"),
        S("Assemble the docker run command", ["--rm --name sandbox-<random>", "--cap-drop ALL, then add only NET_ADMIN, SETUID, SETGID, SETPCAP",
            "--security-opt no-new-privileges", "--read-only, --tmpfs /tmp 256m", "--memory 1g  --pids-limit 300  --cpus 1  --shm-size 512m",
            "IPv6 disabled (sysctl)", "env: TARGET_URL, TARGET_IPS, TARGET_HOSTMAP, TARGET_PORT"], fn="SANDBOX_FLAGS",
          note="All flags live in one list (SANDBOX_FLAGS) so src/sandbox/test_isolation.py tests the very same restrictions as the real fetch. The extra capabilities exist only for the few seconds the entrypoint needs to set the firewall, then they are dropped."),
        S("subprocess.run(cmd, timeout=60 s)", ["host waits for the container"], fn="subprocess.run()", kind="ext"),

        B("src/sandbox/entrypoint.sh", "INSIDE the container, as root for a moment", RED, call=True),
        S("Firewall (iptables, OUTPUT chain)", ["allow loopback", "allow ESTABLISHED,RELATED", "for each target IP: allow tcp to ports 80, 443 and the URL's port",
            "REJECT everything else (fails fast, no hanging)", "default policy DROP"], fn="iptables ...",
          note="Default deny. The page can talk to exactly the IPs the host resolved, nothing else: not the LAN, not other sites, not our host. REJECT instead of DROP so blocked requests fail immediately instead of waiting for a timeout."),
        S("exec setpriv ... -> user pwuser", ["--inh-caps=-all --bounding-set=-all --no-new-privs"], fn="exec setpriv",
          note="From here the browser has no capabilities at all, so it cannot change the firewall rules that were just set (no NET_ADMIN) and cannot gain privileges. Then it runs fetch.py (CMD of the Dockerfile)."),

        B("src/sandbox/fetch.py", "INSIDE the container as pwuser, Playwright + Chromium", RED, call=True),
        S("Read env and build host-resolver-rules", ["MAP host ip, for every pair from the host", "so Chromium never needs DNS (blocked anyway)"], fn="HOSTMAP / RULES"),
        S("Launch Chromium and a fresh context", ["--no-sandbox (Chromium's own sandbox cannot run in a locked-down container; the container IS the sandbox)", "accept_downloads=False: downloads cancelled",
            "service_workers blocked, ignore_https_errors=True (phishing sites often have broken certs)"], fn="p.chromium.launch()", kind="ext"),
        S("page.goto(URL, 20 s, wait_until=load), then wait 1.5 s", ["JavaScript runs, so forms built by scripts appear"], fn="page.goto()", kind="ext"),
        D("Result", [
            ("exception (timeout, blocked, DNS...)", [S("out.error = message, ok False", kind="err")]),
            ("status >= 400", [S("ok False", kind="sus")]),
            ("status < 400", [S("ok True", kind="ok")])],
          note="Anything that is not a loaded page ends as ok False and later becomes fetch_ok = 0."),
        S("Extract raw facts with PAGE_INFO_JS (up to 50 forms, 500 resources)", ["forms: absolute action URL of every <form>", "has_password: any input[type=password]",
            "resources: src/href of script, img, link", "icon: <link rel~=icon> href", "plus status and final_url (after redirects)"], fn="page.evaluate(PAGE_INFO_JS)",
          note="Only raw strings leave the browser. All the decision logic runs on the host, so this script stays tiny and there is little to attack."),
        D("favicon lives on the SAME host as the page?", [
            ("No", [S("skip, favicon_b64 = ''", ["other hosts are firewalled anyway; the host checks the icon URL's domain itself"], kind="sus")]),
            ("Yes", [S("fetch the icon inside the page", ["fetch(url) in page context, refuse if over 200 KB", "bytes -> base64 text"])])],
          fn="FAVICON_JS",
          note="Base64 is ENCODING, not hashing. The container prints one JSON line and JSON cannot carry raw bytes, so image bytes are written as base64 text and decoded on the host, where the perceptual hash is computed."),
        S("print ONE json line, exit", ["container is removed by --rm"], fn="print(json.dumps(out))", kind="data"),

        B("src/content_features.py", "host side again", ORANGE),
        S("RETURN to run_sandbox with the container's stdout", kind="ret"),
        D("Outcome of the docker run", [
            ("timeout (60 s)", [S("docker kill, {ok False, 'timeout'}", kind="err")]),
            ("docker binary missing", [S("{ok False, infra True}", kind="err")]),
            ("ran", [S("parse LAST stdout line as JSON (UNTRUSTED)", ["not valid / not a dict -> {ok False, 'docker failed', infra True}"])])],
          fn="run_sandbox()",
          note="Everything the container prints came from a page we do not control, so it is parsed as untrusted data and only known fields are read."),
        D("What _fetch does with the result", [
            ("infra True (Docker itself failed)", [S("raise SandboxError", ["NOT cached, says nothing about the page"], kind="err"), S("END: the caller handles it (classify.py falls back to the fast model)", kind="end")]),
            ("ok False (page did not load)", [S("NO_CONTENT: all zeros and fetch_ok = 0", kind="sus")]),
            ("ok True", [S("features_from_page(url, data)")])],
          fn="_fetch()",
          note="SandboxError exists so a Docker problem is not mistaken for a dead page. Early on a missing Docker group quietly turned every page into a dead one."),

        B("src/content_features.py", "features_from_page(url, data)", ORANGE),
        S("page_domain = registered_domain(final_url or url)", fn="features_from_page()"),
        S("form_action_mismatch", ["1 if ANY form action starts with http and its registered domain is not '' and not page_domain", "(the form sends the victim's data to another site)"], fn="features_from_page()",
          note="The strongest conceptual signal in the proposal. In practice it fired rarely (importance about 0), because many kits post to the same host or use relative actions."),
        S("external_resource_ratio", ["external = resources whose domain is not page_domain", "ratio = external / total, rounded to 3, 0.0 if no resources"], fn="features_from_page()",
          note="Penalises CDN-heavy legit sites (github scored 0.93). Became the 2nd most important feature in the deep model, but that is partly dataset artefact."),
        S("has_password_field", ["int(bool(has_password))"]),
        S("favicon_brand_match(page_domain, data)", ["see next boxes"], fn="favicon_match()", kind="call"),
        D("Is the icon a known brand's on a page that is NOT that brand?", [
            ("icon URL is on a brand's own domain, page is not", [S("return 1", kind="sus")]),
            ("else decode base64, phash it, closest_brand()", [S("Hamming distance <= 8 and page not on that brand's domains?", ["yes: return 1", "no: return 0"])])],
          note="Two routes: the icon is hot-linked from the brand, or it was copied onto the phishing host and its 64-bit hash is within 8 bits of the brand's stored hash."),
        S("RETURN favicon_brand_match (0 or 1)", kind="ret"),
        S("RETURN the 5 values + fetch_ok = 1", ["cached in data/content_cache.json (computed features only, not the raw page)"], kind="ret",
          note="Known limitation: raw page data is not cached, so a feature change needs a re-fetch."),
        S("DONE", kind="done"),
        S("CONTINUES: Part D (training)", kind="jump"),
    ])


# ======================================================================================
# PART D: training
# ======================================================================================
def part_d():
    return ("PART D  |  Model training",
            "python src/train.py : two models from data/dataset.csv, with every metric that is printed",
            [
        B("src/train.py", "main()", "#fefce8"),
        S("START: python src/train.py", kind="start"),
        S("pd.read_csv('data/dataset.csv')", ["751 rows x 21 columns"], fn="main()", kind="data"),
        S("Choose columns for the FAST model", ["skip = url, label, fetch_ok, 4 CONTENT_COLS, domain_age_days", "url_cols = the remaining 13 URL features"], fn="main()",
          note="fetch_ok is never a feature: most dead pages are phishing takedowns, so the model would learn 'dead = phishing'. domain_age_days is dropped (see Part B). The proposal listed it, so be ready to explain."),
        S("train(df, url_cols, 'data/model.joblib')  FAST MODEL, all 751 rows", fn="train()", kind="call"),

        B("src/train.py", "train(df, feature_cols, model_path)", CALLC, call=True),
        S("X = df[feature_cols], y = df['label']", fn="train()"),
        S("train_test_split(test_size=0.25, random_state=42, stratify=y)", ["563 rows to train, 188 to test", "stratify: both parts keep the same phishing / legit ratio"], fn="train_test_split()",
          note="How stratify works: the function is given the label vector y, so it samples each class separately in proportion, instead of relying on row order. Fixed seed = same split every run."),
        S("RandomForestClassifier(n_estimators=200, max_depth=10, class_weight='balanced', random_state=42).fit(train)", fn="clf.fit()",
          note="200 decision trees, each trained on a bootstrap sample of the rows and a random subset of features at every split (Gini impurity). max_depth=10 stops trees memorising. class_weight=balanced makes a phishing row count about 1.25 and a legit row about 0.83 so the 300/451 imbalance does not bias it. P(phishing) = average over trees of the fraction of phishing training rows in the leaf reached. Why Random Forest: works on mixed numeric features with no scaling, robust on small data, exact TreeSHAP available."),
        S("cross_val_score(cv=5, scoring=f1)  plain 5-fold", ["fold 1..5: train on 4 parts, test on 1, average", "result 0.878 (+/- 0.048)"], fn="cross_val_score()",
          note="NOT shuffled: folds are consecutive blocks of the file (phishing first, then legit), so one fold is unlike the others. That is why plain CV is fragile (earlier runs had an unexplained 0.70 fold). F1 = 2PR/(P+R), the harmonic mean of precision and recall: 1 is perfect, 0.5 is mediocre."),
        S("groups = registered_domain(url); StratifiedGroupKFold(5, shuffle, seed 42)", ["same 5-fold but all URLs of one domain stay on one side", "result 0.815 (+/- 0.044)   <== THE NUMBER TO TRUST"], fn="cross_val_score(groups=)",
          note="300 phishing URLs sit on about 94 domains. With a normal split the same domain is in train and test and the model scores well just by recognising it. Grouped CV tests on domains it has never seen, which is closer to real use."),
        S("Held-out test (188 rows): predict, predict_proba", ["precision 0.86, recall 0.92, F1 0.89 (phishing)", "accuracy 0.91, ROC-AUC 0.963",
            "confusion matrix: legit right 102, false positives 11, false negatives 6, phishing caught 69"], fn="classification_report()",
          note="ROC-AUC = probability that a random phishing URL scores higher than a random legit one (0.5 coin flip, 1 perfect). The test split shares domains with training, so these numbers are optimistic compared with grouped CV."),
        S("SHAP on ALL rows: shap.TreeExplainer(clf).shap_values(X)[..., 1]", ["rank = mean |SHAP| per feature", "direction = sign of correlation between value and push"], fn="shap.TreeExplainer",
          note="Shapley value = a feature's average contribution to the prediction over all orderings of the features. For trees TreeSHAP computes it exactly. baseline + sum of pushes = final probability (checked to 3e-16). Ranking: num_dots 0.143, num_subdomains 0.123, path_length 0.053, url_length 0.051, uses_https 0.042, domain_entropy 0.041, brand_edit_distance 0.032, num_hyphens 0.024; everything after that is under 0.01."),
        S("joblib.dump({'model', 'feature_cols'})", ["feature_cols are saved with the model so classify.py builds the row in the exact column order"], fn="joblib.dump()", kind="data"),
        S("RETURN to main()", kind="ret"),

        B("src/train.py", "main() continues", "#fefce8"),
        S("Output: FAST model", ["data/model.joblib : 13 features, trained on all 751 rows"], fn="data/model.joblib", kind="data"),
        S("loaded = df[df.fetch_ok == 1]", ["290 rows: 88 phishing, 202 legit", "only pages that actually loaded, so zeros mean 'no form' not 'no page'"], fn="main()"),
        S("train(loaded, url_cols + 4 content cols, 'data/model_deep.joblib')  DEEP MODEL", ["same steps as above on 290 rows, 17 features", "plain CV 0.888 (+/- 0.074), grouped CV 0.796 (+/- 0.136)", "test (73 rows): accuracy 0.95, precision 0.85, recall 1.00, AUC 0.993"], fn="train()", kind="call"),
        S("RETURN, deep model saved", ["SHAP: num_dots 0.150, external_resource_ratio 0.085, num_subdomains 0.084, domain_entropy 0.046 ... favicon_brand_match and form_action_mismatch about 0"], fn="data/model_deep.joblib", kind="ret",
          note="The deep model looks a bit better on test but trained on a third of the data and its grouped CV is NOT better (0.796). Its content features rarely fire. That is why the extension uses the fast model on every navigation and keeps deep scan as a manual button."),
        S("DONE: two models on disk", kind="done"),
        S("CONTINUES: Part E (results and evaluation)", kind="jump"),
    ])


# ======================================================================================
# PART E: evaluation
# ======================================================================================
def part_e():
    return ("PART E  |  Evaluation and results breakdown",
            "evaluate.py, validate_holdout.py, list_flagged.py : what each measures and what it found",
            [
        B("src/evaluate.py", "python src/evaluate.py [urls...]", "#f0f9ff"),
        S("START: demo evaluation in the terminal", kind="start"),
        S("Load model.joblib and dataset.csv", fn="main()", kind="data"),
        S("metrics_and_plots(): same 75/25 stratified split as train.py", fn="metrics_and_plots()"),
        S("Held-out test (188 URLs)", ["accuracy 0.910, precision 0.863, recall 0.920, F1 0.890, ROC-AUC 0.963",
            "legit right 102, legit flagged 11, phishing missed 6, phishing caught 69", "prints the wrong URLs"], fn="precision_recall_fscore_support()",
          note="False positives are mostly real login/account pages with deep paths: my.chase.com, outlook.live.com/owa/, login.epicgames.com, cloud.digitalocean.com/registrations/new. False negatives are phishing on short clean URLs: weqweqw.com, sarkariresult.com.cm, duck2store.com. The information needed is not in the URL string."),
        S("Grouped 5-fold out-of-fold predictions (cross_val_predict, predict_proba)", ["every URL is scored by a model that never saw its domain", "this is the honest estimate"], fn="cross_val_predict()"),
        S("Draw reports/metrics.png", ["confusion matrix | ROC curves (held-out and grouped) | SHAP importance bars"], fn="matplotlib", kind="data"),
        S("explain_urls(): classify() each URL in demo/cases.txt (or the ones you pass)", ["ASCII bars of the top SHAP reasons in the terminal", "reports/explanations.png: red pushes towards phishing, blue towards legit"], fn="explain_urls()", kind="call",
          note="classify() is the same function the CLI and the backend use (Part F)."),
        S("RETURN", kind="ret"),

        B("src/validate_holdout.py", "python src/validate_holdout.py : data the model never saw", "#f0f9ff"),
        S("Fresh phishing: openphish_fresh.txt minus any URL in the training set", ["300 URLs"], fn="fresh_phishing()", kind="data"),
        S("Fresh legit, two kinds", ["300 BARE Tranco homepages, ranks 2000 to 20000, not a training domain", "723 REAL crawled URLs (www, paths, queries) from legit_crawled_val.txt, not a training domain"], fn="fresh_legit() / crawled_legit()",
          note="Bare homepages are the easy case the first model memorised; the crawled URLs look like real browsing and are the fair test."),
        S("Score everything with the fast model", fn="clf.predict_proba()"),
        D("Report several cuts", [
            ("all fresh (1323 URLs)", [S("accuracy 0.90, ROC-AUC 0.944")]),
            ("unseen phishing domains only (1139 URLs)", [S("accuracy 0.89, AUC 0.871")]),
            ("real crawled legit vs fresh phishing", [S("accuracy 0.89, AUC 0.940", ["flagged legit 71 of 723 (9.8%) at 0.5"])])],
          note="The old 99.8 percent (bare homepages only) was an artefact. These are the honest numbers."),
        S("Login-path stress test", ["add /login, /signin, /wp-login.php, /account/login?next=/home, /users/sign_in to the same bare legit domains", "flagged as phishing at 0.5: /login 6%, /signin 4%, /account/login?next=/home 2%, /users/sign_in 4%, /wp-login.php 46%"], fn="stress_test()",
          note="The paths are made up and only scored as text, so these are stress numbers, not a real false-positive rate. Before the query-string fix these were 98 to 100 percent for query-style paths; now only the PHP-looking /wp-login.php (46%) stands out, so the model still reacts to file-like paths."),
        S("Threshold table, fast model on fresh data", ["threshold 0.5: phishing caught 86% (259/300), real legit flagged 9.8%", "threshold 0.7: phishing caught 77% (230/300), real legit flagged 3.3% (24/723)"], kind="ok",
          note="Why 0.7 for warnings: at 0.5 about 1 in 10 normal pages would be flagged, too noisy for a browser. 0.7 was chosen from grouped CV on TRAINING data (4.7% legit flagged, 67% phishing caught), not from this fresh set, to avoid tuning on the test data. Caveat: 182 of the 300 fresh phishing URLs are on already-seen domains, so 77% is flattering."),
        S("RETURN", kind="ret"),

        B("src/list_flagged.py", "python src/list_flagged.py : exactly what the extension would warn on", "#f0f9ff"),
        S("Import allowlisted() from backend/api.py and PHISHING_AT from classify.py", ["so the decision is identical to the real extension path"], fn="imports", kind="call"),
        S("Score 600 phishing URLs (both feeds) and 1319 legit URLs", ["warned = (not on the known-sites list) and probability >= 0.7"], fn="main()"),
        S("Write reports/flagged_urls.txt and all_scored_urls.csv", ["TRUE phishing flagged: 501 of 600 (84%), on only 121 distinct domains (pages.dev 150, vercel.app 54, blogspot.com 41, workers.dev 15, github.io 13)", "271 of those 501 were in training",
            "missed: 99 (many just under 0.7)", "legit flagged by the MODEL ALONE: 36 of 1319 (2.7%); in the extension 0, because every legit URL here is a top-20000 site and the known-sites list skips them"], fn="reports/flagged_urls.txt", kind="data",
          note="Do not claim '0 false positives'. That is only because the legit test sites are all on the allowlist. No measurement exists for small, unknown legit sites, such as a new company site; that is the real-world gap. Never open these phishing URLs in a browser."),
        S("RETURN", kind="ret"),

        B("src/ablation.py", "earlier experiment script, kept for the record", "#f0f9ff"),
        S("with / without domain_age_days, plain vs grouped CV, age alone", ["on the early 600-row set: shuffled CV 0.977 -> 0.992 with age, grouped 0.975 -> 0.965 (no gain)", "content features: URL vs URL+content on loaded rows"], fn="main(), content_experiment()",
          note="This is the evidence behind dropping domain age, and behind the claim that content features did not help."),
        B("RESULTS BREAKDOWN", "summary of everything measured", YELLOW),
        S("Fast model, 751 rows, 13 features", ["grouped CV F1 0.815 | test acc 0.91, F1 0.89, AUC 0.963 | fresh: 77% caught, 3.3% real legit warned at 0.7"], kind="ok"),
        S("Deep model, 290 rows, 17 features", ["grouped CV F1 0.796 (+/- 0.136) | test acc 0.95 on 73 rows | no fresh-data check"], kind="sus"),
        S("History of the score, and why it fell", ["first model 1.0 (legit = bare domains, phishing = paths)", "+ real login pages 0.937", "+ domain age looked like 0.992 (shuffled) but grouped showed no gain", "+ trailing slash and www fixes, real crawled legit URLs: grouped 0.815", "each drop removed a shortcut; 0.815 is the honest level of a URL-only model"], kind="data"),
        S("DONE", kind="done"),
        S("CONTINUES: Part F (classifying one URL)", kind="jump"),
    ])


# ======================================================================================
# PART F: classification, all cases
# ======================================================================================
def part_f():
    return ("PART F  |  Classifying one URL: every branch",
            "src/classify.py : python src/classify.py <url> [--deep] (the backend calls the same classify() function)",
            [
        B("src/classify.py", "main() then classify(url, deep)", "#f5f3ff"),
        S("START: python src/classify.py <url> [--deep]", kind="start"),
        S("argparse: url, --deep flag, then result = classify(url, deep)", fn="main()"),
        S("used = 'fast'", fn="classify()"),
        S("extract_url_features(url)", ["the SAME function used for training, otherwise the model reads columns it never saw"], fn="extract_url_features()", kind="call"),
        B("src/features.py", "13 features (full detail in Part B)", CALLC, call=True),
        S("normalise slash and www, parse, compute 13 features", ["url_length, num_dots, num_hyphens, num_subdomains, has_ip_host, has_at_symbol, is_shortener, suspicious_word_count, brand_edit_distance, suspicious_tld, domain_entropy, path_length, uses_https"], fn="extract_url_features()"),
        S("RETURN feats", kind="ret"),
        B("src/classify.py", "classify() continues", "#f5f3ff"),
        D("--deep given?", [
            ("No", [S("path = data/model.joblib", ["fast model, no network"])]),
            ("Yes", [S("fetch_content_features(url, use_cache=False)", ["use_cache=False so checking a URL never pollutes the dataset cache", "jumps into Part C and comes back with the content features"], kind="call")])],
          fn="classify()",
          note="The deep model is only fed REAL page values. If the page did not load, the content values would be meaningless zeros, so we fall back to the fast model instead of feeding it fake data. The jump to the sandbox is Part C."),
        D("(deep only) what did the sandbox return?", [
            ("not --deep", []),
            ("Docker down", [S("used = 'fast (sandbox unavailable: ...)'", ["SandboxError caught", "path stays the fast model"], kind="sus")]),
            ("page not loaded", [S("used = 'fast (page could not be loaded)'", ["fetch_ok = 0", "path stays the fast model"], kind="sus")]),
            ("page loaded", [S("feats.update(content)", ["path = data/model_deep.joblib", "used = 'deep'"], kind="ok")])],
          fn="classify()"),
        S("joblib.load(path) -> clf, feature_cols", fn="joblib.load()", kind="data"),
        D("'domain_age_days' in feature_cols?", [
            ("No (current models)", []),
            ("Yes (an old model)", [S("extract_domain_age_days(url)", ["only an old model trained with age needs it", "missing it would silently mean 'registered today'"], kind="call")])],
          fn="classify()"),
        S("row = {col: feats.get(col, 0)}; X = DataFrame in feature_cols order", fn="classify()"),
        S("proba = clf.predict_proba(X)[0]", ["P(phishing) = proba[1] = average over the 200 trees"], fn="predict_proba()"),
        D("Three-level verdict from P(phishing)", [
            ("P >= 0.7", [S("PHISHING", ["extension: warning page"], kind="err")]),
            ("0.5 <= P < 0.7", [S("SUSPICIOUS", ["shown in the popup only, page not blocked"], kind="sus")]),
            ("P < 0.5", [S("LEGITIMATE", kind="ok")])],
          fn="PHISHING_AT = 0.7, SUSPICIOUS_AT = 0.5",
          note="0.7 was picked from grouped CV on training data: at 0.5, 8.0% of legit flagged and 77% of phishing caught; at 0.7, 4.7% and 67%; at 0.8, 2.2% and 53%. It is a trade-off, not a mathematical optimum. P is the share of tree evidence, not a guarantee that 80% of such sites are phishing."),
        S("SHAP for this URL", ["explainer = shap.TreeExplainer(clf)", "push = explainer.shap_values(X)[0, :, 1]; baseline = expected_value[1] (about 0.50 for the fast model)", "sort by |push|, keep top 5, other_features = sum of the rest"], fn="shap.TreeExplainer",
          note="baseline + all pushes = final probability. A +0.15 means this feature moved the phishing probability up by 15 points for THIS url. It explains the model, it does not prove the model is right."),
        S("Return dict: url, model, verdict, confidence (max of proba), phishing_probability, baseline, explanation[5], other_features", fn="classify() return"),
        S("CLI prints URL, Model, Verdict, Confidence, P(phishing), then the 'Why' lines", fn="main()", kind="data"),
        B("WORKED EXAMPLES", "real outputs of the current fast model", YELLOW),
        S("https://www.google.com/  ->  LEGITIMATE, P = 0.028", ["why: num_dots=1 -0.110, url_length=18 -0.091, num_subdomains=0 -0.079, domain_entropy -0.071, brand_edit_distance=0 -0.067"], kind="ok",
          note="www stripped, trailing slash stripped, short, one dot, no subdomain: every feature pushes towards legit."),
        S("http://paypal-secure-login.verify-account.pages.dev/login.php  ->  PHISHING, P = 0.805", ["why: uses_https=0 +0.154, num_dots=4 +0.141, suspicious_word_count=5 -0.117, num_subdomains=2 +0.068, domain_entropy +0.031"], kind="err",
          note="Note the wrong-way feature: 5 suspicious words push toward LEGIT (-0.117), the dataset artefact. It is still flagged because http, 4 dots and 2 subdomains outweigh it."),
        S("https://www.baturaglobal.com/  ->  SUSPICIOUS, P = 0.528", ["why: brand_edit_distance=9 +0.097, num_dots=1 -0.095, num_subdomains=0 -0.088, path_length=0 +0.080, url_length=24 +0.061"], kind="sus",
          note="A new, harmless site. Not flagged for being new (domain age is not used): the model just finds its short bare URL a little closer to the phishing examples. Below 0.7, so the extension does not block it."),
        S("DONE", kind="done"),
        S("CONTINUES: Part G (backend and Chrome extension)", kind="jump"),
    ])


# ======================================================================================
# PART G: backend + extension
# ======================================================================================
def part_g():
    return ("PART G  |  Chrome extension and backend: every case",
            "user story: a person browses, the extension asks the local backend, and either lets the page load or warns",
            [
        B("Chrome browser", "user types a URL or clicks a link", "#fffbeb"),
        S("START: the user navigates to a URL", ["e.g. a link in an email, or the address bar"], kind="start"),
        S("Chrome fires webNavigation.onBeforeNavigate", ["the page request is already starting: this event cannot cancel it"], fn="onBeforeNavigate", kind="ext",
          note="Why webNavigation and not declarativeNetRequest: DNR rules are static and cannot call a live model. Trade-off: webNavigation cannot block, only redirect a moment later (about 0.15 s), so a fast page may be briefly visible. It is a warning tool, not a firewall."),

        B("extension/background.js", "service worker (Manifest V3)", "#fffbeb"),
        G("frameId == 0 (top-level page)?", [S("ignore (iframe)", kind="end")], yes="Yes", fn="listener"),
        G("URL starts with http:// or https://?", [S("ignore (chrome://, file://, extension pages)", kind="end")], yes="Yes", fn="listener"),
        G("URL is the backend itself (127.0.0.1:5000)?", [S("ignore: never scan our own API", kind="end")], yes="No", no="Yes", fn="listener"),
        G("URL already approved with 'Proceed anyway'?", [S("let it load, no scan", ["chrome.storage.session 'allow' list, cleared when Chrome closes"], kind="ok"), S("PAGE LOADS", kind="done")], yes="No", no="Yes", fn="isAllowed()"),
        S("scanFast(url): POST http://127.0.0.1:5000/scan/fast", ["JSON {url}, AbortController 3 s timeout"], fn="scanFast()", kind="call",
          note="The extension only asks for a verdict. It never fetches or renders the suspicious page itself; any page fetching for a deep scan happens in the Docker sandbox on the backend. Permissions are minimal: webNavigation, storage, tabs, activeTab, host access to 127.0.0.1:5000 only."),

        B("backend/api.py", "Flask, bound to 127.0.0.1 only, no authentication", "#faf5ff", call=True),
        D("get_url(): validate the request", [
            ("body not JSON / no 'url' string", [S("HTTP 400", ["extension sees a non-200 reply = backend failure (badge ?)"], kind="end")]),
            ("longer than 2048 characters", [S("HTTP 400", kind="end")]),
            ("scheme not http or https", [S("HTTP 400", ["file://, chrome:// never reach the pipeline"], kind="end")]),
            ("valid", [S("continue")])],
          fn="get_url()"),
        D("allowlisted(url)?  (registered domain in the known-sites list)", [
            ("Yes", [S("reply LEGITIMATE, model 'allowlist', P 0.0, no reasons", ["note: top 20000 site, not run through the model"], kind="ok")]),
            ("No", [S("classify(url, deep=False)", ["Part F, fast model", "returns verdict, P, SHAP reasons"], kind="call")])],
          fn="scan_fast()",
          note="Allowlist = Tranco top 20000 registered domains (19,967 after exclusions), MINUS shared hosting (github.io, pages.dev, blogspot.com, vercel.app, workers.dev, ...) and MINUS every domain that appears in the phishing feeds. A URL model that flags a Google search or dashboard.render.com is unusable in a browser. This hides model errors on big sites, so the model metrics are measured WITHOUT it. Residual risk: phishing on a subdomain of a mid-ranked legit site not in my feeds."),
        S("RETURN JSON to the extension", ["{verdict, confidence, phishing_probability, model, explanation[], ...}"], kind="ret"),

        B("extension/background.js", "back in the listener", "#fffbeb"),
        D("What came back?", [
            ("null: backend down / timeout / non-200", [S("badge '?' on the tab", ["fail OPEN: page loads, browsing never breaks, failure is visible"], kind="sus"), S("PAGE LOADS", kind="done")]),
            ("verdict LEGITIMATE or SUSPICIOUS", [S("badge cleared", ["page loads normally", "SUSPICIOUS is visible only in the popup"], kind="ok"), S("PAGE LOADS", kind="done")]),
            ("verdict PHISHING (P >= 0.7)", [S("store result in session storage 'r:<url>'", ["chrome.tabs.update(tabId, warning.html?u=<encoded url>)"], kind="err")])],
          fn="listener", note="Only PHISHING redirects the tab."),

        B("extension/warning.html + warning.js", "the extension's own page, what the user sees", "#fef2f2"),
        S("Warning page shown", ["red heading: This page may be a phishing site", "the flagged URL, the phishing probability (e.g. 80%)", "top reasons with signs, e.g. +0.134 uses_https = 0", "buttons: Go back, Proceed anyway"], fn="warning.js", kind="err",
          note="The URL is attacker-controlled text. It is inserted with textContent, never innerHTML, so a crafted URL cannot run script. Manifest V3 also forbids inline scripts, hence the separate .js file."),
        D("The user decides", [
            ("Go back", [S("history.back(), or window.close() if there is no history", ["the phishing site is never used"], kind="ok"), S("END: user safe", kind="done")]),
            ("Proceed anyway", [S("add url to the session allow list", ["location.href = url", "onBeforeNavigate fires again, isAllowed() is true"], kind="sus"), S("PAGE LOADS", kind="done")])],
          fn="buttons", note="The override exists because the model gives false positives (real login pages with deep paths), and it is remembered for the browser session so it does not loop."),

        B("extension/popup.html + popup.js", "user clicks the toolbar icon (works on any tab)", "#f0fdf4"),
        S("START: the user clicks the toolbar icon", ["a separate flow, any time, on any tab"], kind="start"),
        S("activeUrl(): read the active tab", fn="activeUrl()"),
        D("Which page is it?", [
            ("our warning.html", [S("use the ?u= parameter = the FLAGGED site", ["so Deep scan checks the real page, not the extension page"])]),
            ("not http/https", [S("show 'Only http and https pages can be scanned'", kind="sus")]),
            ("normal http(s) page", [S("use tab.url")])],
          fn="activeUrl()"),
        S("run('fast') automatically on open: POST /scan/fast", ["shows verdict, confidence, probability, model, SHAP reasons (textContent)", "backend unreachable -> 'Could not reach the backend. Is backend/api.py running?'"], fn="run('fast')", kind="call"),
        S("user presses 'Deep scan this page': POST /scan/deep", ["same input checks as before, but NO allowlist shortcut"], fn="run('deep')", kind="call"),

        B("backend/api.py", "scan_deep()", "#faf5ff", call=True),
        S("get_url() validation, then classify(url, deep=True)", ["Part F: sandbox fetch (Part C), deep model, SHAP"], fn="scan_deep()", kind="call"),
        D("Deep outcome (shown in the popup 'model:' field)", [
            ("deep", [S("deep model verdict + reasons incl. content features", ["takes several seconds"], kind="ok")]),
            ("fast (page could not be loaded)", [S("fast model answer", ["dead page, bot protection"], kind="sus")]),
            ("fast (sandbox unavailable)", [S("fast model answer", ["Docker not running / no access"], kind="sus")])],
          note="Deep-scanning localhost or any private address always falls back: the SSRF guard refuses non-public IPs on purpose. Demo the deep scan on a public harmless page such as https://example.com."),
        S("RETURN JSON to the popup", kind="ret"),
        S("DONE", kind="done"),
    ])


# ======================================================================================
# PART H: limits
# ======================================================================================
def part_h():
    return ("PART H  |  Known limits and deviations from the proposal",
            "what to say before the evaluator asks", [
        B("LIMITS", "model and data", YELLOW),
        S("START: honest summary", kind="start"),
        S("The model reads the URL only (fast path)", ["it cannot see phishing on a clean short URL: otbtaw.cn, califlaw.vip, 280082365756.com score near 0", "it flags some real login pages with deep paths (my.chase.com, outlook.live.com/owa)"], kind="sus"),
        S("Small, clustered data", ["751 rows, 300 phishing on about 94 domains, one feed, one time window", "grouped CV 0.815 is the honest number; the test split is optimistic"], kind="sus"),
        S("Content features did not help much", ["only 29% of phishing pages (88 of 300) still load; the rest are dead or block the headless browser", "cloaking (harmless page for a bot) is not tested"], kind="sus"),
        S("Known feature flaws", ["suspicious_word_count points the wrong way (curated legit login pages contain login words)", "brand_edit_distance compares the whole label: paypal-secure-login is far from paypal", "external_resource_ratio penalises CDN-heavy legit sites",
            "Dropbox and Discord icons missing from the favicon database"], kind="sus"),
        B("SECURITY", "sandbox and extension", YELLOW),
        S("The sandbox is a container, not a VM", ["a kernel or runtime escape would still reach the host; the Docker daemon is trusted", "controls: SSRF guard, per-IP firewall, no capabilities, read-only fs, limits, 60 s timeout, downloads off, untrusted JSON, 10 automated tests"], kind="sus"),
        S("The extension warns, it cannot block", ["onBeforeNavigate cannot cancel; the redirect arrives about 0.15 s after the request starts", "backend has no authentication and must stay on localhost"], kind="sus"),
        S("The known-sites list hides model errors on big sites", ["metrics are measured without it", "a phishing page on a subdomain of a mid-ranked legit site that is not in my feeds would be skipped"], kind="sus"),
        B("DEVIATIONS FROM THE PROPOSAL", "be ready to explain each", YELLOW),
        S("Domain age (WHOIS) is built but not used by the models", ["no gain on unseen domains, unknown mostly meant .dev/.app hosting, shared hosts return the platform's age, legit class old by construction, 1 to 2 s per lookup"], kind="data"),
        S("PhishTank not used, only OpenPhish", ["no key or sign-up needed; one feed enough for a prototype"], kind="data"),
        S("The default extension check is URL-only; page content is a manual deep scan", ["matches the extended proposal ('fast URL check, deep scan button')"], kind="data"),
        S("Random Forest chosen over XGBoost", ["the proposal allowed either"], kind="data"),
        S("END of the workflow document", kind="done"),
    ])
