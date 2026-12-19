package webintel

import (
 "context"
 "encoding/json"
 "fmt"
)

func (s *Storage) LastImport(ctx context.Context) (int64,error) {
 raw,err:=s.queryReadOnly(ctx,"SELECT COALESCE(MAX(updated_at),0) AS last_import FROM import_statistics")
 if err!=nil {return 0,err}
 var rows []struct { Last int64 `json:"last_import"` }
 if err=json.Unmarshal(raw,&rows);err!=nil {return 0,err}
 if len(rows)!=1 {return 0,fmt.Errorf("unexpected import status")}
 return rows[0].Last,nil
}
