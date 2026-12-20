package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "net/netip"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "syscall"
 "time"

 "github.com/davisnet-it/xray-openbsd/internal/webintel"
)

const (
 reportDir = "/etc/xray"
 reportStateDir = "/var/db/xray-web-report"
 reportEndpoint = "https://api.abuseipdb.com/api/v2/report"
 reportDailyCap = 20
)

type dev5Health struct {
 Status string `json:"status"`
 Detail string `json:"detail"`
 Checked time.Time `json:"checked_at"`
 LastImport time.Time `json:"last_import"`
 Reporting bool `json:"reporting"`
 ReportingMode string `json:"reporting_mode,omitempty"`
}

var dev5HealthState struct {
 sync.RWMutex
 health dev5Health
}

func currentDev5Health() dev5Health {
 dev5HealthState.RLock()
 defer dev5HealthState.RUnlock()
 h:=dev5HealthState.health
 if h.Checked.IsZero() {h.Status="pending"; h.Detail="Waiting for probe"} else if time.Since(h.Checked)>2*time.Minute {
  h.Status="degraded";h.Detail="Web Intelligence worker heartbeat expired"
 }
 return h
}

func trustedReportFile(path string) (os.FileInfo,error) {
 info,err:=os.Lstat(path)
 if err!=nil {return nil,err}
 stat,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || stat.Uid!=0 || !info.Mode().IsRegular() || info.Mode().Perm()&0077!=0 || info.Size()>65536 {
  return nil,errors.New("report file must be root-owned, private, regular, and at most 64 KiB")
 }
 return info,nil
}

func trustedReportDir(dir string) error {
 info,err:=os.Lstat(dir)
 if err!=nil {return err}
 stat,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || stat.Uid!=0 || !info.IsDir() || info.Mode().Perm()&0022!=0 {
  return errors.New("report directory must be root-owned and not group/world writable")
 }
 return nil
}

func writeReportFile(path string, value []byte) error {
 dir:=filepath.Dir(path)
 if err:=trustedReportDir(dir);err!=nil {return err}
 f,err:=os.CreateTemp(dir,".xray-report-")
 if err!=nil {return err}
 defer os.Remove(f.Name())
 if _,err=f.Write(value);err==nil {err=f.Sync()}
 if e:=f.Close();err==nil {err=e}
 if err!=nil {return err}
 if err=os.Rename(f.Name(),path);err!=nil {return err}
 d,err:=os.Open(dir)
 if err!=nil {return err}
 defer d.Close()
 return d.Sync()
}

type webReportMode string

const (
	reportOff webReportMode = "off"
	reportHighOnly webReportMode = "on"
	reportHighAndMedium webReportMode = "on-medium"
	reportSingleProbe webReportMode = "on-medium-single"
)

func parseWebReportMode(raw string) (webReportMode, error) {
	switch mode := webReportMode(strings.TrimSpace(raw)); mode {
	case reportOff, reportHighOnly, reportHighAndMedium, reportSingleProbe:
		return mode, nil
	default:
		return reportOff, errors.New("report mode must be on, on-medium, on-medium-single or off")
	}
}

func reportSetting() (webReportMode, time.Time, error) {
	if err := trustedReportDir(reportDir); err != nil {
		if os.IsNotExist(err) {
			return reportOff, time.Time{}, nil
		}
		return reportOff, time.Time{}, err
	}
	path := filepath.Join(reportDir, "web-report.mode")
	info, err := trustedReportFile(path)
	if os.IsNotExist(err) {
		return reportOff, time.Time{}, nil
	}
	if err != nil {
		return reportOff, time.Time{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return reportOff, time.Time{}, err
	}
	mode, err := parseWebReportMode(string(raw))
	return mode, info.ModTime(), err
}

func reportControl(arg string) error {
	if os.Geteuid() != 0 {
		return errors.New("web-report control requires root")
	}
	switch arg {
	case "status":
		mode, _, err := reportSetting()
		if err != nil {
			return err
		}
		fmt.Println(mode)
		return nil
	case string(reportHighOnly), string(reportHighAndMedium), string(reportSingleProbe), string(reportOff):
		if err := os.MkdirAll(reportDir, 0700); err != nil {
			return err
		}
		if arg != string(reportOff) {
			if _, err := trustedReportFile(filepath.Join(reportDir, "web-report.allowlist")); err != nil {
				return fmt.Errorf("allowlist: %w", err)
			}
			if _, err := trustedReportFile(reputationKeyFile); err != nil {
				return fmt.Errorf("API key: %w", err)
			}
		}
		if active, _, err := reportSetting(); err == nil && string(active) == arg {
			return nil
		}
		return writeReportFile(filepath.Join(reportDir, "web-report.mode"), []byte(arg+"\n"))
	default:
		return errors.New("usage: xray --web-report on|on-medium|on-medium-single|off|status")
	}
}

func reportAllowlist() ([]netip.Prefix,error) {
 path:=filepath.Join(reportDir,"web-report.allowlist")
 if _,err:=trustedReportFile(path);err!=nil {return nil,err}
 raw,err:=os.ReadFile(path)
 if err!=nil {return nil,err}
 var list []netip.Prefix
 for _,line:=range strings.Split(string(raw),"\n"){
  entry,_,_:=strings.Cut(line,"#")
  entry=strings.TrimSpace(entry)
  if entry=="" {continue}
  if addr,err:=netip.ParseAddr(entry);err==nil && addr.Zone()=="" {
   addr=addr.Unmap(); list=append(list,netip.PrefixFrom(addr,addr.BitLen()));continue
  }
  p,err:=netip.ParsePrefix(entry)
  if err!=nil || p.Addr().Is4In6() {return nil,errors.New("invalid web-report allowlist entry")}
  list=append(list,p.Masked())
 }
 return list,nil
}

func reportDescription(rule string) (category, description string) {
	switch rule {
	case webintel.RuleSensitivePath:
		return "19", "HTTP probing targeting sensitive paths"
	case webintel.RuleSensitiveScan:
		return "19", "Repeated HTTP probes targeting distinct sensitive paths"
	case webintel.RuleNotFoundScan:
		return "19", "HTTP path probing with repeated 404 responses and sensitive-path requests"
	case webintel.RuleBruteForce, webintel.RuleRepeatedAuth:
		return "18", "Repeated HTTP authentication failures"
	default:
		return "", ""
	}
}

// A standalone 404 or CONNECT remains ineligible. Only the explicit
// single-probe mode relaxes the evidence count for WEB-001.
func reportRuleEligible(f webintel.Finding, mode webReportMode) bool {
	switch mode {
	case reportHighOnly, reportHighAndMedium, reportSingleProbe:
	default:
		return false
	}
	switch f.Severity {
	case webintel.SeverityHigh:
		return f.RuleID == webintel.RuleSensitiveScan || f.RuleID == webintel.RuleBruteForce
	case webintel.SeverityMedium:
		if mode != reportHighAndMedium && mode != reportSingleProbe {
			return false
		}
	default:
		return false
	}
	switch f.RuleID {
	case webintel.RuleSensitivePath:
		if mode == reportSingleProbe {
			if f.Occurrences < 1 || f.LastSeen < f.FirstSeen {
				return false
			}
			for _, path := range f.Paths {
				if path != "" {
					return true
				}
			}
			return false
		}
		if f.Occurrences < 3 || f.LastSeen < f.FirstSeen || f.LastSeen-f.FirstSeen > 60 {
			return false
		}
		// Use paths only as local corroboration. Never include them in a report.
		var first string
		for _, path := range f.Paths {
			if decoded, err := url.PathUnescape(path); err == nil {
				path = decoded
			}
			if path == "" {
				continue
			}
			if first == "" {
				first = path
			} else if !strings.EqualFold(path, first) {
				return true
			}
		}
	case webintel.RuleNotFoundScan:
		return f.WindowUniquePaths >= 10 && f.WindowNotFoundRatio >= 0.70 && f.WindowSensitivePaths >= 2
	case webintel.RuleRepeatedAuth:
		return f.WindowAuthFailures >= 8
	}
	return false
}

func reportEligible(f webintel.Finding, since int64, list []netip.Prefix, mode webReportMode) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(f.ClientIP)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.Is4() || !isPublicIPv4(net.IP(ip.AsSlice())) || isLocalNetwork(net.IP(ip.AsSlice())) ||
		!reportRuleEligible(f, mode) || f.FirstSeen < since {
		return ip, false
	}
	for _, prefix := range list {
		if prefix.Contains(ip) {
			return ip, false
		}
	}
	return ip, true
}

type reportLedger struct {
 Day string `json:"day"`
 Attempts int `json:"attempts"`
 Checks int `json:"checks"`
 Seen map[string]int64 `json:"seen"`
 PauseUntil int64 `json:"pause_until"`
}

func loadReportLedger(path string, now time.Time) (reportLedger,error) {
 s:=reportLedger{Seen:make(map[string]int64)}
 _,err:=trustedReportFile(path)
 if err==nil {
  var raw []byte
  raw,err=os.ReadFile(path)
  if err==nil {
   err=json.Unmarshal(raw,&s)
   if err==nil && (s.Seen==nil || s.Attempts<0 || s.Attempts>reportDailyCap || s.Checks<0 || s.Checks>reportDailyCap) {err=errors.New("invalid report ledger")}
  }
 } else if os.IsNotExist(err) {err=nil}
 if err!=nil {return s,err}
 day:=now.UTC().Format("2006-01-02")
 if day>s.Day {s.Day=day;s.Attempts=0;s.Checks=0}
 for ip,last:=range s.Seen {if last+86400<=now.Unix() {delete(s.Seen,ip)}}
 return s,nil
}

func (s reportLedger) save(path string) error {
 data,err:=json.Marshal(s);if err!=nil {return err}
 return writeReportFile(path,data)
}

func sendWebReport(ctx context.Context,client *http.Client,endpoint,key string,ip netip.Addr,f webintel.Finding)(int,error) {
 category,description:=reportDescription(f.RuleID)
 if category=="" {return 0,errors.New("unsupported report rule")}
 const layout = "2006-01-02 15:04:05"
 first := time.Unix(f.FirstSeen, 0).UTC().Format(layout)
 last := time.Unix(f.LastSeen, 0).UTC().Format(layout)
 comment := fmt.Sprintf("%s (X-RAY %s). %d observations between %s and %s UTC.",
  description, f.RuleID, f.Occurrences, first, last)
 if f.Occurrences == 1 {
  comment = fmt.Sprintf("%s (X-RAY %s). 1 observation at %s UTC.", description, f.RuleID, first)
 }
 form:=url.Values{"ip":{ip.String()},"categories":{category},"comment":{comment}}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,endpoint,strings.NewReader(form.Encode()))
 if err!=nil {return 0,err}
 req.Header.Set("Accept","application/json")
 req.Header.Set("Content-Type","application/x-www-form-urlencoded")
 req.Header.Set("Key",key)
 res,err:=client.Do(req)
 if err!=nil {return 0,err}
 defer res.Body.Close()
 if res.StatusCode!=http.StatusOK && res.StatusCode!=http.StatusCreated {return res.StatusCode,errors.New("report rejected")}
 var result struct { Data struct { IP string `json:"ipAddress"` } `json:"data"` }
 if err=json.NewDecoder(io.LimitReader(res.Body,64<<10)).Decode(&result);err!=nil {return res.StatusCode,err}
 if result.Data.IP!=ip.String() {return res.StatusCode,errors.New("report response IP mismatch")}
 return res.StatusCode,nil
}

func webReportCycle(ctx context.Context,since,now time.Time,mode webReportMode) error {
 list,err:=reportAllowlist()
 if err!=nil {return err}
 if _,err=trustedReportFile(reputationKeyFile);err!=nil {return err}
 raw,err:=os.ReadFile(reputationKeyFile)
 if err!=nil {return err}
 key:=strings.TrimSpace(string(raw))
 if key=="" {return errors.New("empty AbuseIPDB key")}
 if err=os.MkdirAll(reportStateDir,0700);err!=nil {return err}
 if err=trustedReportDir(reportStateDir);err!=nil {return err}
 path:=filepath.Join(reportStateDir,"ledger.json")
 ledger,err:=loadReportLedger(path,now)
 if err!=nil {return err}
 if ledger.Checks>=reportDailyCap || ledger.Attempts>=reportDailyCap || now.Unix()<ledger.PauseUntil {return nil}
 end:=now.Truncate(time.Second).Add(time.Second)
 from:=end.Add(-30*time.Minute)
 report,err:=dev5Detect(ctx,webintel.AggregationWindow{From:from,To:end},"access",100)
 if err!=nil {return err}
 if report.Truncated {return errors.New("report input truncated; no reports sent")}
 client:=&http.Client{Timeout:4*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 checker:=reputationGuard{key:key,client:client}
 for _,f:=range report.Findings {
  ip,ok:=reportEligible(f,since.Unix()+1,list,mode)
  if !ok || ledger.Seen[ip.String()]!=0 {continue}
  if ctx.Err()!=nil {return ctx.Err()}
  if ledger.Checks>=reportDailyCap || ledger.Attempts>=reportDailyCap {break}
  activeMode,started,err:=reportSetting()
  if err!=nil || activeMode!=mode || !started.Equal(since) {return err}
  // Persist the attempt first. Never retry a potentially accepted report.
  ledger.Checks++
  ledger.Seen[ip.String()]=now.Unix()
  if err=ledger.save(path);err!=nil {return err}
  _,whitelisted,err:=checker.check(ctx,ip.String())
  if err!=nil {
   if err.Error()=="HTTP 429" {
    ledger.PauseUntil=now.Add(time.Hour).Unix()
    if saveErr:=ledger.save(path);saveErr!=nil {return saveErr}
   }
   return fmt.Errorf("provider eligibility check failed: %w",err)
  }
  if whitelisted {continue}
  if activeMode,started,err=reportSetting();err!=nil || activeMode!=mode || !started.Equal(since) {return err}
  ledger.Attempts++
  if err=ledger.save(path);err!=nil {return err}
  status,err:=sendWebReport(ctx,client,reportEndpoint,key,ip,f)
  if status==http.StatusTooManyRequests {
   ledger.PauseUntil=now.Add(time.Hour).Unix()
   if err=ledger.save(path);err!=nil {return err}
   return errors.New("report quota limited by provider")
  }
  if err!=nil {return fmt.Errorf("report not confirmed (HTTP %d)",status)}
  log.Printf("web-report accepted rule=%s ip=%s",f.RuleID,ip)
 }
 return nil
}

func runDev5Web(ctx context.Context,wg *sync.WaitGroup){
 defer wg.Done()
 ticker:=time.NewTicker(30*time.Second)
 defer ticker.Stop()
 for {
  now:=time.Now().UTC()
  probe,cancel:=context.WithTimeout(ctx,4*time.Second)
  h:=dev5Health{Status:"online",Detail:"Web database readable",Checked:now}
  last,err:=webintel.NewStorage(dev5WebDB).LastImport(probe)
  cancel()
  switch {
  case err!=nil: h.Status="offline";h.Detail="Web database unavailable"
  case last<=0: h.Detail="Database readable; no import recorded"
  default:
   h.LastImport=time.Unix(last,0).UTC()
   if now.Sub(h.LastImport)>15*time.Minute {h.Detail="Database readable; no recent imports"}
  }
  mode,since,settingErr:=reportSetting()
  enabled:=settingErr==nil && mode!=reportOff
  h.Reporting=enabled
  h.ReportingMode=string(mode)
  if settingErr!=nil {h.Detail+="; reporting disabled: invalid settings"}
  dev5HealthState.Lock();dev5HealthState.health=h;dev5HealthState.Unlock()
  if h.Status=="online" && enabled {
   job,stop:=context.WithTimeout(ctx,20*time.Second)
   if err:=webReportCycle(job,since,now,mode);err!=nil && ctx.Err()==nil {log.Printf("web-report paused this cycle: %v",err)}
   stop()
  }
  select {case <-ctx.Done():return;case <-ticker.C:}
 }
}
