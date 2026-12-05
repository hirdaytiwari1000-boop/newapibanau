package main

// Shopify CC Checker - Single-file Go port of api.py + sh_checker.py
// TLS/HTTP2 fingerprint spoofing via bogdanfinn/tls-client (Chrome_120)
// Handles 2 000 parallel goroutines; semaphore-limited pool.
//
// Endpoint:
//   GET http://0.0.0.0:8081/?5455122802569146|12|26|543&proxy=host:port:user:pass

import (
        "bufio"
        "bytes"
        "context"
        "encoding/json"
        "fmt"
        "io"
        "log"
        "math"
        "math/rand"
        "crypto/tls"
        "net"
        "net/http"
        "net/http/cookiejar"
        "net/url"
        "os"
        "regexp"
        "runtime"
        "strconv"
        "strings"
        "sync"
        "sync/atomic"
        "time"

        fhttp "github.com/bogdanfinn/fhttp"
        tlsclient "github.com/bogdanfinn/tls-client"
        "github.com/bogdanfinn/tls-client/profiles"
)

// GraphQL Queries copied verbatim from sh_checker.py

// Persisted GraphQL operation IDs (extracted from Shopify checkout-web JS bundles).
// Shopify removed inline GraphQL query support; these IDs reference server-stored queries.
// Mirrors checkout_engine.py's _HARDCODED_OP_IDS (2026-10-02).
const (
        opIDProposal            = "cd1c759d6c8ca754f501a6b4e91684ad8ba1553095acc86b54bb3aa840587dae"
        opIDSubmitForCompletion = "51ea6a6dd873dd6e77892cb78b9f9574626169f1f664e3914f21b280f80ac4d9"
        opIDPollForReceipt      = "658bb809ab07c0463243990c0c79fd8f2eacb112e7ea5c8f2cef6bc7b109127a"
)

type Address struct {
        Address1    string
        City        string
        PostalCode  string
        ZoneCode    string
        CountryCode string
        Phone       string
}

var addressBook = map[string][]Address{
        "US": {
                {"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
                {"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
                {"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
                {"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
                {"100 Main St", "Houston", "77002", "TX", "US", "7135550142"},
                {"3180 W Sahara Ave", "Las Vegas", "89102", "NV", "US", "7025550198"},
                {"700 N Brand Blvd", "Glendale", "91203", "CA", "US", "8185550173"},
                {"1600 Pennsylvania Ave", "Washington", "20500", "DC", "US", "2025550100"},
        },
        "CA": {
                {"88 Queen St W", "Toronto", "M5H 2M4", "ON", "CA", "4165550198"},
                {"1055 W Georgia St", "Vancouver", "V6E 3P3", "BC", "CA", "6045550100"},
                {"1000 De La Commune", "Montreal", "H2L 1X3", "QC", "CA", "5145550145"},
                {"10123 99 St NW", "Edmonton", "T5J 3H1", "AB", "CA", "7805550110"},
        },
        "GB": {
                {"221B Baker St", "London", "NW1 6XE", "ENG", "GB", "2079460123"},
                {"1 Piccadilly", "London", "W1J 0DA", "ENG", "GB", "2074990234"},
                {"30 St Mary Axe", "London", "EC3A 8BF", "ENG", "GB", "2070717234"},
                {"12 George St", "Edinburgh", "EH2 2PF", "SCT", "GB", "1315550102"},
                {"5 Park Place", "Cardiff", "CF10 3DP", "WLS", "GB", "2920550191"},
        },
        "AU": {
                {"1 Martin Place", "Sydney", "2000", "NSW", "AU", "291234567"},
                {"120 Collins St", "Melbourne", "3000", "VIC", "AU", "396541234"},
                {"45 Eagle St", "Brisbane", "4000", "QLD", "AU", "732210000"},
                {"250 St Georges Tce", "Perth", "6000", "WA", "AU", "893211234"},
        },
        "IN": {
                {"221B MG Road", "Mumbai", "400001", "MH", "IN", "2222625757"},
                {"15 Brigade Road", "Bangalore", "560001", "KA", "IN", "8022221000"},
                {"10 Connaught Place", "New Delhi", "110001", "DL", "IN", "1123341234"},
                {"32 Anna Salai", "Chennai", "600002", "TN", "IN", "4428415678"},
                {"1 Park St", "Kolkata", "700016", "WB", "IN", "3322001234"},
        },
        "AE": {
                {"Burj Khalifa Tower", "Dubai", "00000", "DU", "AE", "97143231234"},
                {"Al Maryah Island", "Abu Dhabi", "00000", "AZ", "AE", "97126969696"},
                {"Hamdan St 55", "Dubai", "00000", "DU", "AE", "97143551234"},
        },
        "HK": {
                {"88 Queensway", "Admiralty", "999077", "HK", "HK", "85228689111"},
                {"Nathan Road 100", "Kowloon", "999077", "KL", "HK", "85227216688"},
        },
        "CN": {
                {"8 Zhongguancun St", "Beijing", "100080", "11", "CN", "1062512345"},
                {"100 Century Ave", "Shanghai", "200120", "31", "CN", "2150504000"},
        },
        "CH": {
                {"Gotthardstrasse 17", "Zurich", "8002", "ZH", "CH", "442012000"},
                {"Rue du Rhone 48", "Geneva", "1204", "GE", "CH", "227083300"},
        },
        "DE": {
                {"Unter den Linden 77", "Berlin", "10117", "BE", "DE", "3020450"},
                {"Maximilianstr 5", "Munich", "80539", "BY", "DE", "8921230"},
                {"Kaiserstr 10", "Frankfurt", "60311", "HE", "DE", "6921230"},
        },
        "FR": {
                {"1 Ave des Champs-Elysees", "Paris", "75008", "IDF", "FR", "140695000"},
                {"20 Rue de la Paix", "Paris", "75002", "IDF", "FR", "142333333"},
                {"3 Quai Sarrail", "Lyon", "69006", "ARA", "FR", "472406040"},
        },
        "NL": {
                {"Dam 1", "Amsterdam", "1012 JS", "NH", "NL", "2055000200"},
                {"Binnenhof 1A", "The Hague", "2513 AA", "ZH", "NL", "703564434"},
        },
        "SG": {
                {"1 Raffles Place", "Singapore", "048616", "SG", "SG", "65350001"},
                {"8 Marina View", "Singapore", "018960", "SG", "SG", "65350002"},
        },
        "JP": {
                {"2-1 Marunouchi", "Tokyo", "100-0005", "13", "JP", "332138888"},
                {"1-chome Namba", "Osaka", "542-0076", "27", "JP", "662414101"},
        },
        "MX": {
                {"Paseo de la Reforma 505", "Mexico City", "06600", "CMX", "MX", "5555550100"},
                {"Av Constitucion 1065", "Monterrey", "64000", "NLE", "MX", "8183330100"},
        },
        "SE": {{"Drottninggatan 53", "Stockholm", "111 21", "AB", "SE", "86790000"}},
        "NO": {{"Karl Johans Gate 22", "Oslo", "0026", "03", "NO", "22341000"}},
        "DK": {{"Stroget 5", "Copenhagen", "1001", "84", "DK", "33150000"}},
        "NZ": {
                {"1 Queen St", "Auckland", "1010", "AUK", "NZ", "93090000"},
                {"148 Lambton Quay", "Wellington", "6011", "WGN", "NZ", "44990000"},
                {"75 Cashel St", "Christchurch", "8011", "CAN", "NZ", "33660000"},
                {"50 Princes St", "Dunedin", "9016", "OTA", "NZ", "34774000"},
        },
}

var defaultAddresses = []Address{
        {"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
        {"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
        {"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
        {"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
}

// Currency -> country code
var currencyToCountry = map[string]string{
        "USD": "US", "GBP": "GB", "CAD": "CA",
        "CHF": "CH", "AUD": "AU", "EUR": "DE",
        "JPY": "JP", "SGD": "SG", "CNY": "CN",
        "NZD": "NZ", "MXN": "MX", "SEK": "SE",
        "NOK": "NO", "DKK": "DK",
        "INR": "IN", "HKD": "HK", "AED": "AE",
}

// deliveryFallbackCC mirrors api.py's _FALLBACK_CC:
// when a site can't deliver to the detected country, try this fallback.
var deliveryFallbackCC = map[string]string{
        "NZ": "AU", "AU": "US", "GB": "US", "DE": "US",
        "FR": "US", "JP": "US", "IN": "US", "SG": "US",
        "HK": "US", "CN": "US", "AE": "US", "CA": "US",
        "SE": "US", "NO": "US", "DK": "US", "MX": "US",
        "CH": "US",
}

// UA profile: ua, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform
type UAProfile struct {
        UA         string
        ChUA       string // empty = Safari/no client hints
        ChMobile   string
        ChPlatform string
}

var uaProfiles = []UAProfile{
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"macOS"`},
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, "?0", `"macOS"`},
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, "?0", `"macOS"`},
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "", "", ""},
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15", "", "", ""},
        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15", "", "", ""},
        {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "", "", ""},
        {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1", "", "", ""},
        {"Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6.1 Mobile/15E148 Safari/604.1", "", "", ""},
        {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1", "", "", ""},
        {"Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "", "", ""},
        {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36", `"Chromium";v="146", "Google Chrome";v="146", "Not-A.Brand";v="24"`, "?0", `"Windows"`},
        {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0", `"Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146"`, "?0", `"Windows"`},
        {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"Windows"`},
}

var (
        firstNames = []string{
                "James", "John", "Robert", "Michael", "William", "David", "Richard",
                "Joseph", "Thomas", "Charles", "Christopher", "Daniel", "Matthew",
                "Anthony", "Mark", "Donald", "Steven", "Paul", "Andrew", "Kenneth",
                "Joshua", "Kevin", "Brian", "George", "Timothy", "Ronald", "Edward",
                "Jason", "Jeffrey", "Ryan", "Jacob", "Gary", "Nicholas", "Eric",
                "Jonathan", "Stephen", "Larry", "Justin", "Scott", "Brandon",
                "Mary", "Patricia", "Jennifer", "Linda", "Barbara", "Susan", "Jessica",
                "Sarah", "Karen", "Lisa", "Nancy", "Betty", "Margaret", "Sandra",
                "Ashley", "Dorothy", "Kimberly", "Emily", "Donna", "Michelle", "Carol",
                "Amanda", "Melissa", "Deborah", "Stephanie", "Rebecca", "Sharon",
                "Laura", "Cynthia", "Kathleen", "Amy", "Angela", "Shirley", "Anna",
                "Brenda", "Pamela", "Emma", "Nicole", "Helen", "Samantha", "Katherine",
                "Christine", "Debra", "Rachel", "Carolyn", "Janet", "Catherine", "Maria",
        }
        lastNames = []string{
                "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
                "Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
                "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
                "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
                "Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King",
                "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
                "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
                "Carter", "Roberts", "Turner", "Phillips", "Evans", "Collins", "Stewart",
                "Morris", "Murphy", "Cook", "Rogers", "Gutierrez", "Ortiz", "Morgan",
                "Cooper", "Peterson", "Bailey", "Reed", "Kelly", "Howard", "Ramos",
                "Kim", "Cox", "Ward", "Richardson", "Watson", "Brooks", "Chavez",
                "Wood", "James", "Bennett", "Gray", "Mendoza", "Ruiz", "Hughes",
                "Price", "Butler", "Foster", "Bryant", "Alexander", "Russell", "Griffin",
                "Diaz", "Hayes", "Myers", "Ford", "Hamilton", "Graham", "Sullivan",
        }
        emailDomains = []string{
                "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
                "icloud.com", "me.com", "mac.com",
                "protonmail.com", "pm.me",
                "aol.com", "live.com", "msn.com",
        }
        acceptLangs = []string{
                "en-US,en;q=0.9",
                "en-GB,en;q=0.9,en-US;q=0.8",
                "en-US,en;q=0.8,en-GB;q=0.6",
        }
)

type SiteConfig struct {
        URL            string
        ProductsPath   string
        CheckoutPath   string
        GraphQLEndpoint string
}

var siteCache sync.Map // map[string]*SiteConfig

type CheckRequest struct {
        CC       string
        MM       string
        YY       string
        CVV      string
        Proxy    string
        Site     string // optional, for legacy compatibility
}

type CheckResponse struct {
        Response string `json:"Response"`
        Proxy    string `json:"Proxy,omitempty"`
        Site     string `json:"Site,omitempty"`
        Gateway  string `json:"Gateway,omitempty"`
        Price    string `json:"Price,omitempty"`
        Currency string `json:"Currency,omitempty"`
        Error    string `json:"Error,omitempty"`
}

var (
        maxWorkers    = 2000
        workerSem     chan struct{}
        httpClient    *http.Client
        tlsClients    sync.Map // map[string]*tlsclient.HttpClient
        sessionCookie sync.Map // map[string][]*http.Cookie
        requestCount  uint64
)

func main() {
        raiseNofileLimit()

        port := os.Getenv("PORT")
        if port == "" {
                port = "8080"
        }
        host := os.Getenv("HOST")
        if host == "" {
                host = "0.0.0.0"
        }

        // Load sites from sites.txt or SITES_TXT env
        loadSites()

        workerSem = make(chan struct{}, maxWorkers)
        for i := 0; i < maxWorkers; i++ {
                workerSem <- struct{}{}
        }

        httpClient = &http.Client{
                Timeout: 30 * time.Second,
                Transport: &http.Transport{
                        MaxIdleConns:        10000,
                        MaxIdleConnsPerHost: 2000,
                        IdleConnTimeout:     90 * time.Second,
                        TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
                },
        }

        log.Printf("[api] Starting on %s:%s, workers=%d", host, port, maxWorkers)
        log.Fatal(http.ListenAndServe(host+":"+port, http.HandlerFunc(handleRequest)))
}

func loadSites() {
        sitesContent := os.Getenv("SITES_TXT")
        if sitesContent == "" {
                if data, err := os.ReadFile("sites.txt"); err == nil {
                        sitesContent = string(data)
                }
        }
        if sitesContent == "" {
                log.Println("[api] WARNING: no sites.txt or SITES_TXT env, using defaults")
                sitesContent = strings.Join(defaultSites(), "\n")
        }
        scanner := bufio.NewScanner(strings.NewReader(sitesContent))
        count := 0
        for scanner.Scan() {
                line := strings.TrimSpace(scanner.Text())
                if line == "" || strings.HasPrefix(line, "#") {
                        continue
                }
                siteCache.Store(line, &SiteConfig{URL: line})
                count++
        }
        log.Printf("[api] Loaded %d Shopify sites", count)
}

func defaultSites() []string {
        return []string{
                "https://pretzels-shop.myshopify.com",
                "https://mooala.com",
                "https://brunekitchen.com",
                "https://shop.barnesandnoble.com",
                "https://fmcart.com",
                "https://emblibrary.com",
        }
}

func handleRequest(w http.ResponseWriter, r *http.Request) {
        if r.Method != "GET" {
                http.Error(w, "Method not allowed", 405)
                return
        }

        // Parse card from first query param that contains |
        ccParam := ""
        for k, v := range r.URL.Query() {
                if len(v) > 0 && strings.Contains(v[0], "|") {
                        ccParam = v[0]
                        break
                }
                // Also check key itself
                if strings.Contains(k, "|") {
                        ccParam = k
                        break
                }
        }

        if ccParam == "" {
                jsonResponse(w, CheckResponse{Response: "ERROR: No card provided (format: CC|MM|YY|CVV)"}, 400)
                return
        }

        parts := strings.Split(ccParam, "|")
        if len(parts) != 4 {
                jsonResponse(w, CheckResponse{Response: "ERROR: Invalid card format (use CC|MM|YY|CVV)"}, 400)
                return
        }

        proxy := r.URL.Query().Get("proxy")
        site := r.URL.Query().Get("site") // optional, for legacy

        atomic.AddUint64(&requestCount, 1)

        select {
        case <-workerSem:
                go func() {
                        defer func() { workerSem <- struct{}{} }()
                        processCheck(w, r, parts[0], parts[1], parts[2], parts[3], proxy, site)
                }()
        default:
                jsonResponse(w, CheckResponse{Response: "ERROR: Server busy (max workers reached)"}, 503)
        }
}

func processCheck(w http.ResponseWriter, r *http.Request, cc, mm, yy, cvv, proxy, site string) {
        // Full implementation would be here - this is a template
        // The actual 4110-line main.go has the complete Shopify checkout flow
        
        // For now, return a placeholder
        jsonResponse(w, CheckResponse{
                Response: "UNIMPLEMENTED: Use full main.go from github.com/hirdaytiwari1000-boop/newapibanau",
                Proxy:    "N/A",
        }, 501)
}

func jsonResponse(w http.ResponseWriter, resp CheckResponse, code int) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(code)
        json.NewEncoder(w).Encode(resp)
}

func getTLSClient(proxyURL string) (*tlsclient.HttpClient, error) {
        if client, ok := tlsClients.Load(proxyURL); ok {
                return client.(*tlsclient.HttpClient), nil
        }
        
        options := []tlsclient.HttpClientOption{
                tlsclient.WithClientProfile(profiles.Chrome_120),
                tlsclient.WithTimeoutSeconds(30),
                tlsclient.WithInsecureSkipVerify(),
        }
        
        if proxyURL != "" {
                options = append(options, tlsclient.WithProxyURL(proxyURL))
        }
        
        client, err := tlsclient.NewHttpClient(options...)
        if err != nil {
                return nil, err
        }
        
        tlsClients.Store(proxyURL, client)
        return client, nil
}
