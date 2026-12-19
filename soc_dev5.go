package main

import (
 "context"
 "fmt"
 "net/http"
 "sort"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/davisnet-it/xray-openbsd/internal/webintel"
)

const dev5WebDB = "/var/db/xray-webintel/webintel.db"

type socItem struct {
 finding
 Key string `json:"key"`
 Sensor string `json:"sensor"`
 Web *webintel.Finding `json:"web,omitempty"`
}

type socSnapshot struct {
 items []socItem
 expires time.Time
 webOK bool
 webTruncated bool
}

var socCache = struct {
 sync.Mutex
 data map[string]socSnapshot
 busy map[string]chan struct{}
}{data: make(map[string]socSnapshot), busy: make(map[string]chan struct{})}

func dev5Window(window dashboardWindow) webintel.AggregationWindow {
 end := window.end.Truncate(time.Second).Add(time.Second)
 return webintel.AggregationWindow{From:end.Add(window.start.Sub(window.end)), To:end}
}

func dev5Detect(ctx context.Context, win webintel.AggregationWindow, source string, limit int) (webintel.DetectionReport,error) {
 select {
 case webIntelSlot <- struct{}{}:
  defer func(){ <-webIntelSlot }()
 case <-ctx.Done():
  return webintel.DetectionReport{},ctx.Err()
 }
 return webintel.NewDetector(webintel.NewStorage(dev5WebDB)).Detect(ctx,win,source,limit)
}

func socRank(severity string) int {
 switch severity {
 case "Critical": return 0
 case "High": return 1
 case "Medium": return 2
 default: return 3
 }
}

func socBuild(ctx context.Context, window dashboardWindow) (socSnapshot,error) {
 events,err:=dashboardEvents(ctx,window,"("+findingTypes+")")
 if err!=nil { return socSnapshot{},err }
 rows,_:=buildFindings(events)
 out:=socSnapshot{items:make([]socItem,0,len(rows))}
 for _,row:=range rows {
  out.items=append(out.items,socItem{finding:row,Key:fmt.Sprintf("net:%d",row.ID),Sensor:"network"})
 }
 webCtx,cancel:=context.WithTimeout(ctx,4*time.Second)
 defer cancel()
 report,err:=dev5Detect(webCtx,dev5Window(window),"all",100)
 if err==nil {
  out.webOK=true
  out.webTruncated=report.Truncated
  for i:=range report.Findings {
   f:=&report.Findings[i]
   severity:=f.Severity
   if severity!="" { severity=strings.ToUpper(severity[:1])+severity[1:] }
   out.items=append(out.items,socItem{finding:finding{
    Title:f.RuleID+" · "+f.Description,Severity:severity,Category:f.Category,Source:f.ClientIP,
    First:time.Unix(f.FirstSeen,0).UTC(),Last:time.Unix(f.LastSeen,0).UTC(),RawCount:int(f.Occurrences),
    View:"Review",Target:strings.Join(f.VHosts,", "),
   },Key:fmt.Sprintf("web:%s:%s:%d",f.RuleID,f.ClientIP,f.FirstSeen),Sensor:"web",Web:f})
  }
 }
 sort.SliceStable(out.items,func(i,j int)bool{
  a,b:=out.items[i],out.items[j]
  if socRank(a.Severity)!=socRank(b.Severity) {return socRank(a.Severity)<socRank(b.Severity)}
  if !a.Last.Equal(b.Last) {return a.Last.After(b.Last)}
  return a.Key < b.Key
 })
 out.expires=time.Now().Add(15*time.Second)
 return out,nil
}

func socLoad(ctx context.Context,key string,window dashboardWindow) (socSnapshot,error){
 for {
  socCache.Lock()
  if data,ok:=socCache.data[key];ok && time.Now().Before(data.expires) {
   socCache.Unlock(); return data,nil
  }
  if done:=socCache.busy[key];done!=nil {
   socCache.Unlock()
   select {case <-done: continue; case <-ctx.Done(): return socSnapshot{},ctx.Err()}
  }
  done:=make(chan struct{})
  socCache.busy[key]=done
  socCache.Unlock()
  data,err:=socBuild(ctx,window)
  socCache.Lock()
  if err==nil && ctx.Err()==nil {socCache.data[key]=data}
  delete(socCache.busy,key)
  close(done)
  socCache.Unlock()
  return data,err
 }
}

func socPage(rows []socItem, source, mode string, page, size int) ([]socItem,[4]int,int,int) {
 var kpi [4]int
 selected:=make([]socItem,0,size)
 total:=0
 for _,row:=range rows {
  if source!="all" && row.Sensor!=source || mode!="All" && row.View!=mode {continue}
  kpi[socRank(row.Severity)]++
  total++
 }
 pages:=max(1,(total+size-1)/size)
 page=min(page,pages)
 start:=(page-1)*size
 n:=0
 for _,row:=range rows {
  if source!="all" && row.Sensor!=source || mode!="All" && row.View!=mode {continue}
  if n>=start { selected=append(selected,row) }
  n++
  if len(selected)==size {break}
 }
 return selected,kpi,total,page
}

func socAPI(w http.ResponseWriter,r *http.Request){
 window,ok:=dashboardRequest(w,r);if !ok{return}
 q:=r.URL.Query()
 source,mode,page,size:=q.Get("source"),q.Get("view"),1,25
 if source=="" {source="all"}
 if mode=="" {mode="All"}
 if (source!="all" && source!="network" && source!="web") || (mode!="All" && mode!="Review" && mode!="Diagnostics") {
  http.Error(w,"invalid SOC filter",400);return
 }
 for key,dst:=range map[string]*int{"page":&page,"size":&size} {
  if raw:=q.Get(key);raw!="" {
   n,err:=strconv.Atoi(raw)
   if err!=nil || n<1 || key=="size" && n>100 || n>1000000 {http.Error(w,"invalid pagination",400);return}
   *dst=n
  }
 }
 key:=q.Get("range");if key=="" {key="24h"}
 data,err:=socLoad(r.Context(),key,window)
 if err!=nil {http.Error(w,"SOC history unavailable",503);return}
 rows,kpi,total,page:=socPage(data.items,source,mode,page,size)
 w.Header().Set("Cache-Control","no-store")
 writeJSON(w,map[string]any{"findings":rows,"kpi":kpi,"total":total,"page":page,"pages":max(1,(total+size-1)/size),
  "web_available":data.webOK,"web_truncated":data.webTruncated})
}
