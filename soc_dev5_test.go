package main

import (
 "context"
 "fmt"
 "net/http"
 "net/http/httptest"
 "net/netip"
 "strings"
 "testing"
 "time"

 "github.com/davisnet-it/xray-openbsd/internal/webintel"
)

func TestDev5SOCPageFiltersAndCounts(t *testing.T) {
 rows:=[]socItem{
  {finding:finding{Severity:"Critical",View:"Review"},Key:"a",Sensor:"web"},
  {finding:finding{Severity:"High",View:"Review"},Key:"b",Sensor:"network"},
  {finding:finding{Severity:"Medium",View:"Review"},Key:"c",Sensor:"web"},
  {finding:finding{Severity:"Diagnostic",View:"Diagnostics"},Key:"d",Sensor:"network"},
 }
 actual,kpi,total,page:=socPage(rows,"all","All",2,2)
 if total!=4 || page!=2 || len(actual)!=2 || actual[0].Key!="c" || kpi!=[4]int{1,1,1,1} {
  t.Fatalf("unexpected page: len=%d kpi=%v total=%d page=%d",len(actual),kpi,total,page)
 }
 actual,kpi,total,page=socPage(rows,"web","Review",99,1)
 if total!=2 || page!=2 || len(actual)!=1 || actual[0].Key!="c" || kpi!=[4]int{1,0,1,0} {
  t.Fatalf("unexpected web page: len=%d kpi=%v total=%d page=%d",len(actual),kpi,total,page)
 }
}

func TestDev5SOCRejectsBadRequestsBeforeDB(t *testing.T){
 for _,test:=range []struct{ method,url string; code int }{
  {"POST","/api/soc",405},
  {"GET","/api/soc?source=other",400},
  {"GET","/api/soc?size=101",400},
  {"GET","/api/soc?page=0",400},
  {"GET","/api/soc?range=all",400},
 }{
  w:=httptest.NewRecorder()
  socAPI(w,httptest.NewRequest(test.method,test.url,nil))
  if w.Code!=test.code {t.Fatalf("%s %s: got %d want %d",test.method,test.url,w.Code,test.code)}
 }
}

func TestDev5ReportOnlyRecentHighConfidencePublicFindings(t *testing.T){
 f:=webintel.Finding{RuleID:webintel.RuleBruteForce, Severity:webintel.SeverityHigh, ClientIP:"8.8.8.8", FirstSeen:20}
 if _,ok:=reportEligible(f,20,nil,reportHighOnly);!ok {t.Fatal("expected eligible synthetic finding")}
 if _,ok:=reportEligible(f,21,nil,reportHighOnly);ok {t.Fatal("historical finding eligible")}
 if _,ok:=reportEligible(f,20,[]netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")},reportHighOnly);ok {t.Fatal("allowlisted IP eligible")}
 for _,ip:=range []string{"127.0.0.1","10.0.0.3","192.0.2.3","not-an-ip"}{
  check:=f;check.ClientIP=ip
  if _,ok:=reportEligible(check,20,nil,reportHighOnly);ok {t.Fatalf("ineligible address %s accepted",ip)}
 }
 f.RuleID=webintel.RuleNotFoundScan
 if _,ok:=reportEligible(f,20,nil,reportHighOnly);ok {t.Fatal("unapproved rule eligible")}
}

func TestDev5ReportWireFormatAndNoRawEvidence(t *testing.T){
 f:=webintel.Finding{
  RuleID:webintel.RuleBruteForce, FirstSeen:20, LastSeen:23, Occurrences:10,
  Paths:[]string{"private-id"},VHosts:[]string{"private-host"},
 }
 for _,code:=range []int{200,429} {
  t.Run(fmt.Sprint(code),func(t *testing.T){
   server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    if err:=r.ParseForm();err!=nil {t.Error(err)}
    if r.Method!="POST" || r.Header.Get("Key")!="test-key" || r.PostForm.Get("categories")!="18" || r.PostForm.Get("ip")!="8.8.8.8" {
     t.Error("unexpected request format")
    }
    if strings.Contains(r.PostForm.Get("comment"),"private") {t.Error("raw evidence leaked")}
    w.WriteHeader(code)
    fmt.Fprint(w,`{"data":{"ipAddress":"8.8.8.8"}}`)
   }))
   defer server.Close()
   ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
   defer cancel()
   status,err:=sendWebReport(ctx,server.Client(),server.URL,"test-key",netip.MustParseAddr("8.8.8.8"),f)
   if status!=code || (err!=nil)!=(code==429) {t.Fatalf("status=%d error=%v",status,err)}
  })
 }
}
