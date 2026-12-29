package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Reset  = "\033[0m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Blue   = "\033[34m"
	Purple = "\033[35m"
	Cyan   = "\033[36m"
	Orange = "\033[38;5;214m"
	White  = "\033[37m"

	Bold      = "\033[1m"
	Underline = "\033[4m"
	ClearLine = "\033[2K"
)

const (
	version = "1.2"
	author  = "zeytrox.lol"
)

const rook = `

      ____  ____  ____  __ __
     / __ \/ __ \/ __ \/ //_/
    / /_/ / / / / / / / ,<
   / _, _/ /_/ / /_/ / /| |                            .::.
  /_/ |_|\____/\____/_/ |_|                 _()_       _::_
                                  _O      _/____\_   _/____\_
           _  _  _     ^^__      / //\    \      /   \      /
          | || || |   /  - \_   {     }    \____/     \____/
          |_______| <|    __<    \___/     (____)     (____)
    _     \__ ___ / <|    \      (___)      |  |       |  |
   (_)     |___|_|  <|     \      |_|       |__|       |__|
  (___)    |_|___|  <|______\    /   \     /    \     /    \
  _|_|_    |___|_|   _|____|_   (_____)   (______)   (______)
 (_____)  (_______) (________) (_______) (________) (________)
 /_____\  /_______\ /________\ /_______\ /________\ /________\

`

const help = `
Usage: rook <command> [options]

Commands:
  scan    Scan ports on a target IP or domain
  dirs    Fuzz directories on a target URL
  subs    Fuzz subdomains on a target URL
  brute   Brute-force options (http, ftp, ssh, smb)

`

func main() {
	banner()

	if len(os.Args) < 2 {
		printUsage()
		return
	}

	flag.Usage = printUsage
	flag.Parse()

	var (
		scanCmd  = flag.NewFlagSet("scan", flag.ExitOnError)
		serverIp = scanCmd.String("ip", "scan_ip", "Ip to Portscan")

		dirsCmd     = flag.NewFlagSet("dirs", flag.ExitOnError)
		dirsUrl     = dirsCmd.String("u", "fuzz_url", "Url to dir fuzz")
		dirsList    = dirsCmd.String("L", "wordlist", "Wordlist for dir fuzz")
		dirsThreads = dirsCmd.Int("t", 32, "Threads used for dir fuzz")
		dirsFilter  = dirsCmd.String("f", "", "Filter status codes")

		subsCmd     = flag.NewFlagSet("subs", flag.ExitOnError)
		subsDomain  = subsCmd.String("d", "fuzz_domain", "Domain to sub fuzz")
		subsList    = subsCmd.String("L", "wordlist", "Wordlist for sub fuzz")
		subsThreads = subsCmd.Int("t", 32, "Threads used for sub fuzz")

		bruteCmd               = flag.NewFlagSet("brute", flag.ExitOnError)
		bruteIp                = bruteCmd.String("ip", "brute_ip", "Ip to brute")
		bruteUrl               = bruteCmd.String("url", "brute_url", "Url to brute")
		bruteUser              = bruteCmd.String("u", "root", "User to brute")
		brutePassList          = bruteCmd.String("pL", "rockyou.txt", "Password list for brute")
		bruteHttpUserFieldName = bruteCmd.String("uF", "username", "User fieldname for brute")
		bruteHttpPassFieldName = bruteCmd.String("pF", "password", "Password fieldname for brute")
		jsonType               = bruteCmd.Bool("json", false, "Use json type")
	)

	if flag.NFlag() == 0 && flag.NArg() == 0 {
		fmt.Println(Green + "Usage: [rook scan|brute|strike|pawn|mate] [options]\nUse the -h or --help flag to see the flags and subcommands" + Reset)
		return
	}

	switch os.Args[1] {
	case "scan":
		scanCmd.Parse(os.Args[2:])
		ips, err := net.LookupHost(*serverIp)

		if err == nil && len(ips) > 0 {
			fmt.Printf("[+] Scanning %s\n", ips[0])
		} else {
			fmt.Printf("[-] Please provide a valid ip.\n")
		}

	case "dirs":
		dirsCmd.Parse(os.Args[2:])
		u, err := url.ParseRequestURI(*dirsUrl)
		if err == nil && u.Scheme != "" && u.Host != "" {
			fmt.Printf("[+] Fuzzing dirs %s\n", *dirsUrl)
			var filter = strings.Split(*dirsFilter, ",")
			var codes = make([]int, 0, len(filter))
			for _, codeStr := range filter {
				code, err := strconv.Atoi(strings.TrimSpace(codeStr))
				if err != nil {
					continue
				}
				codes = append(codes, code)
			}

			dirsearch(*dirsUrl, *dirsList, *dirsThreads, codes)

		} else {
			fmt.Printf("[-] Please provide a valid url.\n")
		}

	case "subs":
		subsCmd.Parse(os.Args[2:])
		ips, err := net.LookupHost(*subsDomain)

		if err == nil && len(ips) > 0 {
			fmt.Printf("[+] Fuzzing subs %s\n", *subsDomain)
			subfinder(*subsDomain, *subsList, *subsThreads)
		} else {
			fmt.Printf("[-] Please provide a valid domain.\n")
		}

	case "brute":
		if len(os.Args) < 3 {
			fmt.Println("[-] Provide all args")
			return
		}
		switch os.Args[2] {
		case "http":
			bruteCmd.Parse(os.Args[3:])
			u, err := url.ParseRequestURI(*bruteUrl)

			if err == nil && u.Scheme != "" && u.Host != "" {
				fmt.Printf("[+] Http brute url:%s ufield:%s user:%s pfield:%s pList:%s json:%t\n", *bruteUrl, *bruteHttpUserFieldName, *bruteUser, *bruteHttpPassFieldName, *brutePassList, *jsonType)
			} else {
				fmt.Printf("[-] Please provide a valid url.\n")
			}

		case "ftp":
			bruteCmd.Parse(os.Args[3:])
			ips, err := net.LookupHost(*bruteIp)

			if err == nil {
				fmt.Printf("[+] Ftp brute ip:%s user:%s pList:%s\n", ips[0], *bruteUser, *brutePassList)
			} else {
				fmt.Printf("[-] Please provide a valid ip.\n")
			}

		case "ssh":
			bruteCmd.Parse(os.Args[3:])
			ips, err := net.LookupHost(*bruteIp)

			if err == nil {
				fmt.Printf("[+] Ssh brute ip:%s user:%s pList:%s\n", ips[0], *bruteUser, *brutePassList)
			} else {
				fmt.Printf("[-] Please provide a valid ip.\n")
			}

		case "smb":
			bruteCmd.Parse(os.Args[3:])
			ips, err := net.LookupHost(*bruteIp)

			if err == nil {
				fmt.Printf("[+] Smb brute ip:%s user:%s pList:%s\n", ips[0], *bruteUser, *brutePassList)
			} else {
				fmt.Printf("[-] Please provide a valid ip.\n")
			}
		}

	}
}

func portScanIpVO(ip string) {

}

func dirsearch(url string, wordlist string, threads int, filter []int) {
	file, err := os.Open(wordlist)
	if err != nil {
		fmt.Println("[-] Worlist not found")
		return
	}
	defer file.Close()

	var client = &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     30 * time.Second,
			DisableKeepAlives:   false,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	url = strings.TrimRight(url, "/")

	var wg sync.WaitGroup
	var dirs = make(chan string, threads*2)

	var lock sync.Mutex

	worker := func() {
		defer wg.Done()
		for dir := range dirs {
			getUrl := fmt.Sprintf("%s/%s", url, dir)
			var err error
			var resp *http.Response

			backoff := 100 * time.Millisecond
			for attemps := 0; attemps < 5; attemps++ {
				resp, err = client.Get(getUrl)
				if err == nil {
					break
				}

				time.Sleep(backoff)
				backoff *= 2
			}

			if err != nil {
				lock.Lock()
				fmt.Printf("%s\r%s[-] Timeout/Error: %s%s\n", ClearLine, Red, getUrl, Reset)
				lock.Unlock()
				continue
			}

			resp.Body.Close()

			lock.Lock()
			if resp.StatusCode != 404 && !slices.Contains(filter, resp.StatusCode) {
				var c = Green
				if resp.StatusCode == 403 {
					c = Blue
				}
				fmt.Printf("%s\r%s[%d] Found: %s%s\n", ClearLine, c, resp.StatusCode, getUrl, Reset)
			} else {
				fmt.Printf("%s\r%s[*] Scanning: %s%s", ClearLine, Orange, getUrl, Reset)
			}
			lock.Unlock()
		}
	}

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go worker()
	}

	var scanner = bufio.NewScanner(file)
	for scanner.Scan() {
		dir := scanner.Text()
		if strings.TrimSpace(dir) != "" && !strings.HasPrefix(dir, "#") {
			dirs <- dir
		}
	}

	close(dirs)
	wg.Wait()
	fmt.Printf("%s\r%s[+] Directory scan complete.%s\n", ClearLine, Blue, Reset)
}

func subfinder(domain string, wordlist string, threads int) {
	file, err := os.Open(wordlist)
	if err != nil {
		fmt.Println("[-] Wordlist not found")
		return
	}
	defer file.Close()

	var resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 1500 * time.Millisecond,
			}
			return d.DialContext(ctx, "udp", "1.1.1.1:53")
		},
	}

	var lock sync.Mutex
	var wg sync.WaitGroup
	var subs = make(chan string, threads*2)

	worker := func() {
		defer wg.Done()
		for sub := range subs {
			subxdomain := fmt.Sprintf("%s.%s", sub, domain)
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			ips, err := resolver.LookupHost(ctx, subxdomain)
			cancel()

			lock.Lock()
			if err == nil && len(ips) > 0 {
				fmt.Printf("%s\r%s[+] Found: %s%s\n", ClearLine, Green, subxdomain, Reset)
			} else {
				fmt.Printf("%s\r%s[*] Scanning: %s%s", ClearLine, Orange, subxdomain, Reset)
			}
			lock.Unlock()
		}
	}

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go worker()
	}

	var scanner = bufio.NewScanner(file)
	for scanner.Scan() {
		sub := scanner.Text()
		if strings.TrimSpace(sub) != "" {
			subs <- sub
		}
	}

	close(subs)
	wg.Wait()

	fmt.Printf("%s\r%s[+] Subdomain scan complete.%s\n", ClearLine, Blue, Reset)
}

func banner() {
	fmt.Print(Purple + rook + Reset)
	fmt.Printf(" %s[%sRook Exploitation Framework%s]%s\n", Bold, Green, Cyan, Reset)
	fmt.Printf(" %s├─ Version :%s %s\n", Cyan, Reset, version)
	fmt.Printf(" %s└─ Author  :%s %s\n", Cyan, Reset, author)
}

func printUsage() {
	fmt.Print(help)
}
