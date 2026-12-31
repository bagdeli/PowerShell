# Windows CryptoAPI decodes CTLs locally. No chain building or URL retrieval.
function Get-TrustDigest([byte[]]$Bytes){
 $hash=[Security.Cryptography.SHA256]::Create()
 try{[BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','')}finally{$hash.Dispose()}
}
function Read-KavoshCtl([byte[]]$Bytes,[string]$Usage,[switch]$Reference){
 Add-Type -AssemblyName System.Security
 if(!('KavoshCtl' -as [type])){
 Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
public class KavoshCtl {
 [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
 [StructLayout(LayoutKind.Sequential)] struct Context {public uint Type; public IntPtr Data; public uint Size; public IntPtr Info;}
 [StructLayout(LayoutKind.Sequential)] struct Info {
  public uint Version; public Blob Usage,Id,Seq;
  public System.Runtime.InteropServices.ComTypes.FILETIME Update,Next;
  public IntPtr Algorithm; public Blob Params; public uint Count; public IntPtr Entries;
 }
 [StructLayout(LayoutKind.Sequential)] struct Entry {public Blob Subject,Attributes;}
 [DllImport("crypt32.dll",SetLastError=true)] static extern IntPtr CertCreateCTLContext(uint type,byte[] buf,int size);
 [DllImport("crypt32.dll")] static extern bool CertFreeCTLContext(IntPtr ctl);
 [DllImport("crypt32.dll",SetLastError=true)] static extern bool CryptVerifyCertificateSignatureEx(IntPtr prov,uint encoding,uint subjectType,IntPtr subject,uint issuerType,IntPtr issuer,uint flags,IntPtr reserved);
 public static void CheckIssuer(IntPtr leaf,IntPtr issuer){
  if(!CryptVerifyCertificateSignatureEx(IntPtr.Zero,1,2,leaf,2,issuer,0,IntPtr.Zero))throw new Win32Exception();
 }
 public DateTime Updated;
 public string[] Ids;
 public KavoshCtl(byte[] bytes,string usage){
  IntPtr ptr=CertCreateCTLContext(0x10001,bytes,bytes.Length);
  if(ptr==IntPtr.Zero)throw new Win32Exception();
  try{
   Context c=(Context)Marshal.PtrToStructure(ptr,typeof(Context));
   Info i=(Info)Marshal.PtrToStructure(c.Info,typeof(Info));
   if(i.Usage.Size!=1 || Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(i.Usage.Data))!=usage || i.Count==0 || i.Count>100000)throw new Exception("Unexpected Windows list type or size.");
   Updated=DateTime.FromFileTimeUtc(((long)i.Update.dwHighDateTime<<32)|(uint)i.Update.dwLowDateTime);
   Ids=new string[i.Count];
   for(int n=0;n<i.Count;n++){
    Entry e=(Entry)Marshal.PtrToStructure(IntPtr.Add(i.Entries,n*Marshal.SizeOf(typeof(Entry))),typeof(Entry));
    if(e.Subject.Size==0 || e.Subject.Size>128)throw new Exception("Invalid CTL identifier.");
    byte[] b=new byte[e.Subject.Size];Marshal.Copy(e.Subject.Data,b,0,b.Length);
    Ids[n]=BitConverter.ToString(b).Replace("-","");
   }
  }finally{CertFreeCTLContext(ptr);}
 }
}
'@
 }
 $cms=New-Object Security.Cryptography.Pkcs.SignedCms
 $cms.Decode($Bytes)
 if($cms.SignerInfos.Count -ne 1 -or $cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.10.1'){throw 'Invalid signed CTL.'}
 $cms.CheckSignature($true)
 $info=New-Object KavoshCtl -ArgumentList @($Bytes,$Usage)
 if($Reference){
  $ca=@($cms.Certificates|Where-Object {(Get-TrustDigest $_.RawData) -eq '56625EC7886445706FE74CCD2ABF69B7C9C9CCDE3C7354903AF1C8F0E30E9D1C'})
  $leaf=$cms.SignerInfos[0].Certificate
  if($ca.Count -ne 1 -or $leaf.Subject -notlike 'CN=Microsoft Certificate Trust List Publisher,*' -or
   $info.Updated -gt [datetime]::UtcNow.AddMinutes(10) -or $info.Updated -lt $leaf.NotBefore.ToUniversalTime() -or $info.Updated -gt $leaf.NotAfter.ToUniversalTime()){throw 'Unrecognized Microsoft CTL publisher or date. Refresh Kavosh and check the clock.'}
  [KavoshCtl]::CheckIssuer($leaf.Handle,$ca[0].Handle)
 }
 [pscustomobject]@{Updated=$info.Updated;Ids=$info.Ids;Digest=Get-TrustDigest $cms.ContentInfo.Content;Signer=$cms.SignerInfos[0].Certificate.Thumbprint}
}
function Read-TrustBundle($Folder){
 $manifest=Get-Content -LiteralPath "$Folder\Snapshot.json" -Raw | ConvertFrom-Json
 $expected=@{}
 foreach($row in $manifest.Files){
  if($row.Name -notmatch '^(?:[a-f0-9]{40}\.crt|(?:authroot|disallowedcert)stl\.(?:cab|stl)|disallowedcert\.sst|pinrules\.sst|pinrulesstl\.cab)$' -or $expected.ContainsKey($row.Name)){throw 'Invalid snapshot file list.'}
  $expected[$row.Name]=$row.SHA256
 }
 foreach($name in 'authrootstl.cab','disallowedcertstl.cab','authrootstl.stl','disallowedcertstl.stl','disallowedcert.sst'){
  if(!$expected[$name]){throw "Missing reference entry $name"}
 }
 $items=@(Get-ChildItem -LiteralPath $Folder -Force)
 if($items.Count -ne ($expected.Count+1)){throw 'Unexpected or missing snapshot files.'}
 foreach($file in $items){
  if($file.Attributes -band [IO.FileAttributes]::ReparsePoint -or $file.PSIsContainer){throw 'Unexpected snapshot link or directory.'}
  if($file.Name -ne 'Snapshot.json' -and (Get-TrustDigest ([IO.File]::ReadAllBytes($file.FullName))) -ne $expected[$file.Name]){throw "Damaged snapshot file $($file.Name)"}
 }
 $auth=Read-KavoshCtl ([IO.File]::ReadAllBytes("$Folder\authrootstl.stl")) '1.3.6.1.4.1.311.10.3.9' -Reference
 $deny=Read-KavoshCtl ([IO.File]::ReadAllBytes("$Folder\disallowedcertstl.stl")) '1.3.6.1.4.1.311.10.3.30' -Reference
 foreach($id in $auth.Ids){
  if($id -notmatch '^[A-F0-9]{40}$' -or !$expected["$id.crt"] -or (New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList "$Folder\$id.crt").Thumbprint -ne $id){throw "Missing or incorrect reference certificate $id"}
 }
 $sst=New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
 $sst.Import([IO.File]::ReadAllBytes("$Folder\disallowedcert.sst"))
 if(!$sst.Count){throw 'Empty disallowed certificate store.'}
 $blocked=@(foreach($cert in $sst){Get-TrustDigest $cert.RawData})
 [pscustomobject]@{AuthRoot=$auth;Disallowed=$deny;Blocked=$blocked;PreparedUtc=$manifest.PreparedUtc}
}
function New-TrustBundle($Parent){
 $ErrorActionPreference='Stop'
 $stamp=[datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
 $work="$Parent\pending-$stamp"
 [void][IO.Directory]::CreateDirectory($work)
 $exe="$env:SystemRoot\System32\certutil.exe"
 Write-Host 'Downloading Microsoft trust lists on this connected PC...'
 if($script:TraceFile){Write-RunEvent START Trust.Download}
 & $exe -syncWithWU $work > "$Parent\sync-$stamp.log"
 if($LASTEXITCODE){throw "Windows Update sync failed. See sync-$stamp.log"}
 foreach($n in 'authrootstl','disallowedcertstl'){
  if($script:TraceFile){Write-RunEvent START Trust.Verify}
  & $exe -verifyCTL "$work\$n.cab" $work > "$Parent\$n-$stamp.log"
  if($LASTEXITCODE){throw "Windows rejected $n. See $n-$stamp.log"}
  & "$env:SystemRoot\System32\expand.exe" "$work\$n.cab" "$work\$n.stl" | Out-Null
  if($LASTEXITCODE){throw "Extraction failed for $n"}
 }
 $files=@(foreach($file in Get-ChildItem -LiteralPath $work -File){
  [pscustomobject]@{Name=$file.Name;SHA256=Get-TrustDigest ([io.file]::ReadAllBytes($file.FullName))}
 })
 @{PreparedUtc=[datetime]::UtcNow.ToString('o');Files=$files}|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$work\Snapshot.json" -Encoding UTF8
 $new=Read-TrustBundle $work
 $prior=Get-TrustFolder $Parent
 if($prior){
  $old=$null
  try{$old=Read-TrustBundle $prior}catch{Write-Warning 'Previous snapshot unavailable. Retaining it for inspection.'}
  if($old -and ($old.AuthRoot.Updated -gt $new.AuthRoot.Updated -or $old.Disallowed.Updated -gt $new.Disallowed.Updated)){throw 'Received an older list. Existing snapshot retained.'}
  if((Split-Path $prior -Leaf) -ge $stamp){throw 'Check the preparation clock.'}
 }
 [io.directory]::Move($work,"$Parent\$stamp")
 Write-Host "Verified. Copy the application including Optional\Trust\$stamp to the offline computer."
}
function Get-TrustFolder($Parent){
 if(Test-Path -LiteralPath $Parent){
  Get-ChildItem -LiteralPath $Parent -Directory|Where-Object {$_.Name -match '^\d{8}T\d{9}Z$'}|Sort-Object Name -Descending|Select-Object -First 1 -ExpandProperty FullName
 }
}
function Compare-TrustList($Local,$Reference){
 if(!$Reference){return 'NoReference'}
 if(!$Local){return 'NoCache'}
 if($Local.Digest -eq $Reference.Digest){return 'Match'}
 if($Local.Updated -lt $Reference.Updated){return 'Behind'}
 if($Local.Updated -gt $Reference.Updated){return 'Newer'}
 return 'Different'
}
function Get-TrustReview($Parent,$Destination){
 $ErrorActionPreference='Stop'
 $folder=Get-TrustFolder $Parent
 $ref=$null
 $errors=New-Object Collections.ArrayList
 if($folder){
  try{
   if($script:TraceFile){Write-RunEvent START Trust.Reference}
   $ref=Read-TrustBundle $folder
   $age=([datetime]::UtcNow-([datetime]$ref.PreparedUtc).ToUniversalTime()).TotalDays
   if($age -gt 30 -or $age -lt -0.01){[void]$errors.Add('Reference preparation date is outside the 30 day window. Refresh on a connected PC.')}
  }catch{if($script:TraceFile){Write-RunEvent ERROR Trust.Reference $_};$ref=$null;[void]$errors.Add("Reference rejected. $($_.Exception.Message)")}
 }else{[void]$errors.Add('Reference missing. Run Update.cmd C on the connected PC.')}
 $sub='SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate'
 $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
 $policy=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot')
 $settings=@(foreach($name in 'RootDirUrl','DisableRootAutoUpdate','EnableDisallowedCertAutoUpdate'){
  $k=if($name -eq 'RootDirUrl'){$key}else{$policy}
  $v=if($k){$k.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
  [pscustomobject]@{Property=$name;Value=if($null -eq $v){'Unset'}else{$v}}
 })
 $lists=@(foreach($kind in 'AuthRoot','Disallowed'){
  $prefix='';$oid='9'
  if($kind -eq 'Disallowed'){$prefix='DisallowedCert';$oid='30'}
  $local=$null;$sync=$null
  if($key){
   try{
    $bytes=$key.GetValue($prefix+'LastSyncTime')
    if($bytes -and $bytes.Length -eq 8){$sync=[datetime]::FromFileTimeUtc([bitconverter]::ToInt64($bytes,0)).ToString('o')}
    $raw=$key.GetValue($prefix+'EncodedCtl')
    if($raw){$local=Read-KavoshCtl $raw "1.3.6.1.4.1.311.10.3.$oid"}
   }catch{[void]$errors.Add("$kind cache unreadable. $($_.Exception.Message)")}
  }
  $remote=$ref.$kind
  [pscustomobject]@{Source=$kind;State=Compare-TrustList $local $remote;LocalUtc=if($local){$local.Updated.ToString('o')};LocalEntries=if($local){$local.Ids.Count};LastSyncUtc=$sync
   ReferenceUtc=if($remote){$remote.Updated.ToString('o')};ReferenceEntries=if($remote){$remote.Ids.Count};PreparedUtc=$ref.PreparedUtc
   LocalDigest=$local.Digest;ReferenceDigest=$remote.Digest;Signer=$remote.Signer}
 })
 if($key){$key.Close()};if($policy){$policy.Close()}
 $denied=@()
 $certs=@(foreach($store in 'Disallowed','Root','CA'){
  if($script:TraceFile){Write-RunEvent START ("Trust."+$store)}
  $container=$null
  try{
   $container=New-Object Security.Cryptography.X509Certificates.X509Store -ArgumentList $store,([Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
   $container.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly,OpenExistingOnly')
   foreach($cert in $container.Certificates){
    $digest=Get-TrustDigest $cert.RawData
    $state=if($store -eq 'Disallowed'){'LocalBlock'}elseif($digest -in $denied){'Conflict'}elseif(!$ref){'NoReference'}elseif($digest -in $ref.Blocked){'BlockMatch'}elseif($store -eq 'CA'){'Intermediate'}elseif($cert.Thumbprint -in $ref.AuthRoot.Ids){'Listed'}else{'Unlisted'}
    if($store -eq 'Disallowed'){$denied+=@($digest)}
    [pscustomobject]@{Source=$store;State=$state;Subject=$cert.Subject;Issuer=$cert.Issuer;Thumbprint=$cert.Thumbprint;SHA256=$digest;ExpiresUtc=$cert.NotAfter.ToUniversalTime().ToString('o');Expired=($cert.NotAfter -lt (Get-Date))}
   }
  }catch{if($script:TraceFile){Write-RunEvent ERROR ("Trust."+$store) $_};[void]$errors.Add("$store inventory incomplete. $($_.Exception.Message)")}
  finally{if($container){$container.Close()}}
 })
 $result=[pscustomobject]@{Computer=$env:COMPUTERNAME;CheckedUtc=[datetime]::UtcNow.ToString('o');Lists=$lists;Settings=$settings;Certificates=$certs;Errors=@($errors);SstCount=if($ref){$ref.Blocked.Count}}
 $result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$Destination\Trust.json" -Encoding UTF8
 if($ref){
  foreach($kind in 'AuthRoot','Disallowed'){$ref.$kind.Ids|Set-Content -LiteralPath "$Destination\$kind-IDs.txt" -Encoding ASCII}
  $ref.Blocked|Set-Content -LiteralPath "$Destination\Disallowed-SST-SHA256.txt" -Encoding ASCII
 }
 return $result
}
