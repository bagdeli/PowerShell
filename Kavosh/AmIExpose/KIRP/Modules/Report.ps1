function EncodeHtml($value){[Net.WebUtility]::HtmlEncode([string]$value)}
function Grid($title,$items,$columns){
 $html.WriteLine('<h2>'+(EncodeHtml $title)+'</h2>')
 if(!$items){$html.WriteLine('<p>No entries available.</p>');return}
 $html.WriteLine('<div><table><thead><tr>')
 foreach($col in $columns){$html.WriteLine('<th>'+(EncodeHtml $col)+'</th>')}
 $html.WriteLine('</tr></thead><tbody>')
 foreach($item in $items){
  $style='';if($item.State -in 'ERROR','PARTIAL','REVIEW'){$style=' class="gap"'}
  $html.WriteLine('<tr'+$style+'>')
  foreach($col in $columns){$html.WriteLine('<td>'+(EncodeHtml $item.$col)+'</td>')}
  $html.WriteLine('</tr>')
 }
 $html.WriteLine('</tbody></table></div>')
}
function Publish {
 $status | Export-Csv -LiteralPath (Join-Path $root 'Coverage.csv') -NoTypeInformation -Encoding UTF8
 $summary=@(foreach($key in ($counts.Keys | Sort-Object)){[pscustomobject]@{Event=$key;Count=$counts[$key]}})
 $gaps=@($status | Where-Object {$_.State -in 'ERROR','PARTIAL'}).Count
 $heading="$machine | $($os.Caption) | $($os.Version) build $($os.BuildNumber)"
 $period="Requested event window (UTC): $from to $to. Snapshots taken after window end."
 $warning='Live triage only. Missing or altered logs, audit policy, retention and clock drift can distort results. Counts are selected records, not people or confirmed intrusions.'
 $summaryData=[ordered]@{
  Tool='KIRP';Version=$toolVersion;Schema=1;Case=$caseId;Mode=$Mode;EnginePreference=$Engine
  StartUtc=$started.ToString('o');FromUtc=$from;ToUtc=$to;Days=$Days
  FailedOrPartial=$gaps;Skipped=@($status | Where-Object State -eq SKIP).Count;Empty=@($status | Where-Object State -eq EMPTY).Count
  ScannerReviews=$scanReview;ScannerRuns=@($runs);EventCounts=$summary;Notes=@($notes)
  PlannedExitCode=$exitStatus;Limitations=$warning
 }
 [IO.File]::WriteAllText((Join-Path $root 'Summary.json'),(ConvertTo-Json -InputObject $summaryData -Depth 6),$utf)
 $html=Writer (Join-Path $root 'Report.html')
 try{
 $html.WriteLine(@'
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>KIRP | Server triage</title><style>
body{margin:4% auto;padding:0 3%;max-width:1180px;background:#f4f7fa;color:#152e43;font:15px/1.55 Segoe UI,Arial,sans-serif}header{background:#113147;color:white;border-left:8px solid #19c2ab;padding:25px}h1{margin:8px 0;font-size:26px}h2{margin:30px 0 10px;font-size:19px}div{overflow:auto}table{border-collapse:collapse;background:white;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid #dce6eb;overflow-wrap:anywhere}th{background:#d7e8ee}.gap,aside{background:#fff0d5;color:#75360c}aside{padding:13px;margin-top:14px}b{color:#087363}@media print{div{overflow:visible}tr{break-inside:avoid}body{margin:0}header{color:black}}
</style></head><body><header>
'@)
 $html.WriteLine((EncodeHtml $brand)+' / KIRP 2.1.0 / CONFIDENTIAL<h1>'+(EncodeHtml $heading)+'</h1>'+(EncodeHtml $caseId)+'<br>'+(EncodeHtml $period)+'</header>')
 $html.WriteLine("<p><b>$($features.Count) features &nbsp; $($services.Count) services &nbsp; $($apps.Count) software entries &nbsp; $($hot.Count) QFE entries</b></p>")
 $html.WriteLine("<aside>$gaps failed or partial sources. Review SKIP and EMPTY separately. $warning</aside>")
 $html.WriteLine("<p>Mode $Mode | Requested engine $Engine | Runs $($runs.Count) | Scanner reviews $scanReview | Skipped $($summaryData.Skipped) | Empty $($summaryData.Empty)</p>")
 if($runs.Count){Grid 'Scan runs - review original logs' $runs @('Engine','Target','State','Exit','Result','Log','ErrorLog','Note')}
 if($leads.Count){Grid 'Review leads - context required' $leads @('Type','Name','Evidence')}
 $html.WriteLine('<h2>Review points</h2>')
 foreach($text in $notes){$html.WriteLine('<p>'+(EncodeHtml $text)+'</p>')}
 if(!$notes.Count){$html.WriteLine('<p>No automatic review points. This is not a clean bill of health.</p>')}
 Grid 'Installed roles and service signals' $roles @('Role','Evidence')
 Grid 'Selected records by event' $summary @('Event','Count')
 Grid 'Latest selected records per channel (up to eight each)' $preview @('UTC','Channel','RecordID','EventID','Action','Subject','Target','SourceAddress','LogonType')
 Grid 'Collection coverage' $status @('Source','State','Rows','Detail')
 $html.WriteLine('<p>See Forensic.txt, 08_Timeline and the original exported records in 07_Events. Validate Manifest.csv independently.</p></body></html>')
 }finally{$html.Dispose()}
 $txt=Writer (Join-Path $root 'Forensic.txt')
 try{
 foreach($line in $brand,"KIRP $toolVersion | $Mode | Scans $($runs.Count) | Reviews $scanReview",$caseId,$heading,$period,$warning,"Operator: $($principal.Identity.Name)","Report UTC: $([datetime]::UtcNow.ToString('o'))",'','REVIEW POINTS'){$txt.WriteLine([string]$line)}
 foreach($line in $notes){$txt.WriteLine($line)}
 $txt.WriteLine('SELECTED EVENTS | count')
 foreach($item in $summary){$txt.WriteLine("$($item.Event) | $($item.Count)")}
 $txt.WriteLine('Investigate by UTC, channel and record ID. Logon type 2 = interactive, 3 = network, 10 = remote interactive. RDP 1149 alone does not confirm desktop use.')
 $txt.WriteLine('COVERAGE | State | Rows | Detail')
 foreach($item in $status){$txt.WriteLine("$($item.Source) | $($item.State) | $($item.Rows) | $($item.Detail)")}
 $txt.WriteLine('SNAPSHOTS AND TIMELINES | Native output may be localized. EVTX files listed by size only.')
 foreach($file in (Get-ChildItem -LiteralPath $root -Directory | Get-ChildItem -File | Sort-Object FullName)){
  $txt.WriteLine("`r`n===== $($file.Directory.Name)/$($file.Name) | $($file.Length) bytes =====")
  if($file.Extension -in '.txt','.csv'){foreach($line in [IO.File]::ReadLines($file.FullName)){$txt.WriteLine($line)}}
 }
 }finally{$txt.Dispose()}
}
