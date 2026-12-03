<#
.SYNOPSIS
    Upload files/folders to transfer.it from the command line - no installs, pure PowerShell + built-in .NET.

.DESCRIPTION
    Talks to transfer.it's MEGA backend directly (anonymous ephemeral session, end-to-end encrypted
    AES-128-CTR + CBC-MAC, WebSocket upload), the same way the transfer.it web page does.
    Protocol ported from the community transferit-py project (reverse-engineered, unofficial):
    if MEGA changes the web client, this can break.

    Works in Windows PowerShell 5.1 (.NET Framework 4.7.2+) and PowerShell 7+.
    Each path becomes its own transfer; the share link(s) end up on the clipboard.

    transfer.it needs a sender email whenever you set -Expiry, -Password, -Message or -Recipient.
    Set it once with:  [Environment]::SetEnvironmentVariable('TRANSFERIT_SENDER','you@example.com','User')

.EXAMPLE
    .\transferit-up.ps1 .\video.mkv
.EXAMPLE
    .\transferit-up.ps1 .\Season1 -Expiry 7d -Password hunter2
.EXAMPLE
    Get-ChildItem *.mkv | .\transferit-up.ps1 -Expiry 30d -MaxDownloads 10
.EXAMPLE
    .\transferit-up.ps1 .\file.zip -Recipient alice@x.com,bob@x.com -Message "Here you go"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName, ValueFromRemainingArguments)]
    [Alias('FullName')]
    [string[]]$Path,

    [string]$Expiry,                      # 30m, 2h, 7d, 1w, 1y, 1y6m3d (m = minutes) ... omit = no expiry
    [string]$Password,
    [string]$Title,                       # default: file/folder name
    [string]$Message,
    [string]$Sender = $env:TRANSFERIT_SENDER,
    [string[]]$Recipient,
    [ValidateRange(1, [int]::MaxValue)][int]$MaxDownloads,
    [ValidateRange(1, 32)][int]$Concurrency = 8,
    [switch]$NotifyExpiry,
    [switch]$NoClipboard
)

begin {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'Continue'
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

    # ---------------------------------------------------------------- input checks
    function ConvertFrom-Duration([string]$text) {
        $s = $text.Trim().ToLower().Replace(' ', '')
        if ($s -match '^\d+$') { return [long]$s }
        $units = @{ s = 1; m = 60; h = 3600; d = 86400; w = 604800; y = 31536000 }
        $total = [long]0; $consumed = 0
        foreach ($m in [regex]::Matches($s, '(\d+)([smhdwy])')) {
            $total += [long]$m.Groups[1].Value * $units[$m.Groups[2].Value]
            $consumed += $m.Length
        }
        if ($consumed -ne $s.Length -or $total -le 0) { throw "Can't parse -Expiry '$text'; use e.g. 30m, 2h, 7d, 1w, 1y, 1y6m3d (m = minutes)." }
        if ($total -gt 3650L * 86400) { throw "-Expiry can be at most 10 years." }
        return $total
    }
    $expirySeconds = $null
    if ($Expiry) { $expirySeconds = ConvertFrom-Duration $Expiry }
    if (($Expiry -or $Password -or $Message -or $Recipient -or $NotifyExpiry) -and -not $Sender) {
        throw "-Expiry, -Password, -Message, -Recipient and -NotifyExpiry need a sender email. Pass -Sender or set `$env:TRANSFERIT_SENDER."
    }
    if ($NotifyExpiry -and -not $Expiry) { throw "-NotifyExpiry requires -Expiry." }

    # ---------------------------------------------------------------- crypto + WebSocket core (C#)
    if (-not ('TransferIt.Core' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TransferIt
{
    public static class Core
    {
        static readonly uint[] CrcTable = MakeCrcTable();
        static uint[] MakeCrcTable()
        {
            var t = new uint[256];
            for (uint n = 0; n < 256; n++)
            {
                uint c = n;
                for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                t[n] = c;
            }
            return t;
        }
        // zlib-compatible crc32 (continuation: Crc32(b, Crc32(a)) == Crc32(a+b))
        public static uint Crc32(byte[] data, int off, int len, uint crc)
        {
            crc = ~crc;
            for (int i = off; i < off + len; i++) crc = CrcTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
            return ~crc;
        }

        public static byte[] A32ToBytes(uint[] a)
        {
            var b = new byte[a.Length * 4];
            for (int i = 0; i < a.Length; i++)
            {
                b[i * 4] = (byte)(a[i] >> 24); b[i * 4 + 1] = (byte)(a[i] >> 16);
                b[i * 4 + 2] = (byte)(a[i] >> 8); b[i * 4 + 3] = (byte)a[i];
            }
            return b;
        }
        public static uint[] BytesToA32(byte[] b)
        {
            int n = (b.Length + 3) / 4;
            var p = new byte[n * 4];
            Buffer.BlockCopy(b, 0, p, 0, b.Length);
            var a = new uint[n];
            for (int i = 0; i < n; i++)
                a[i] = ((uint)p[i * 4] << 24) | ((uint)p[i * 4 + 1] << 16) | ((uint)p[i * 4 + 2] << 8) | p[i * 4 + 3];
            return a;
        }
        public static string B64(byte[] b) { return Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_'); }
        public static byte[] UnB64(string s)
        {
            s = s.Replace('-', '+').Replace('_', '/');
            return Convert.FromBase64String(s + new string('=', (4 - s.Length % 4) % 4));
        }
        public static uint[] RandA32(int n)
        {
            var b = new byte[n * 4];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return BytesToA32(b);
        }

        static ICryptoTransform Enc(byte[] key, CipherMode mode, byte[] iv)
        {
            var aes = Aes.Create();
            aes.Mode = mode; aes.Padding = PaddingMode.None; aes.Key = key;
            if (iv != null) aes.IV = iv;
            return aes.CreateEncryptor();
        }
        static byte[] Run(ICryptoTransform t, byte[] data)
        {
            var o = new byte[data.Length];
            if (data.Length > 0) t.TransformBlock(data, 0, data.Length, o, 0);
            return o;
        }
        public static byte[] EcbEncrypt(byte[] key, byte[] data) { using (var t = Enc(key, CipherMode.ECB, null)) return Run(t, data); }

        public static byte[] EncryptAttr(string json, uint[] key)
        {
            var k = new uint[8];
            Array.Copy(key, k, Math.Min(key.Length, 8));
            var ak = A32ToBytes(new uint[] { k[0] ^ k[4], k[1] ^ k[5], k[2] ^ k[6], k[3] ^ k[7] });
            var raw = Encoding.UTF8.GetBytes("MEGA" + json);
            var padded = new byte[(raw.Length + 15) / 16 * 16];
            Buffer.BlockCopy(raw, 0, padded, 0, raw.Length);
            using (var t = Enc(ak, CipherMode.CBC, new byte[16])) return Run(t, padded);
        }

        // AES-CTR encrypt + CBC-MAC of one chunk (matches MEGA web client encrypter.js)
        public static byte[] EncryptChunk(byte[] data, uint[] ulKey, long offset, out uint[] mac)
        {
            var key = A32ToBytes(new uint[] { ulKey[0], ulKey[1], ulKey[2], ulKey[3] });
            var nonce = A32ToBytes(new uint[] { ulKey[4], ulKey[5] });
            int blocks = (data.Length + 15) / 16;
            var ctr = new byte[blocks * 16];
            ulong c0 = (ulong)offset / 16;
            for (int i = 0; i < blocks; i++)
            {
                Buffer.BlockCopy(nonce, 0, ctr, i * 16, 8);
                ulong c = c0 + (ulong)i;
                for (int j = 0; j < 8; j++) ctr[i * 16 + 15 - j] = (byte)(c >> (8 * j));
            }
            var ks = EcbEncrypt(key, ctr);
            var ct = new byte[data.Length];
            for (int i = 0; i < data.Length; i++) ct[i] = (byte)(data[i] ^ ks[i]);

            var iv = new byte[16];
            Buffer.BlockCopy(nonce, 0, iv, 0, 8); Buffer.BlockCopy(nonce, 0, iv, 8, 8);
            if (data.Length == 0) { mac = BytesToA32(iv); return ct; }
            var padded = new byte[blocks * 16];
            Buffer.BlockCopy(data, 0, padded, 0, data.Length);
            byte[] cbc;
            using (var t = Enc(key, CipherMode.CBC, iv)) cbc = Run(t, padded);
            var last = new byte[16];
            Buffer.BlockCopy(cbc, cbc.Length - 16, last, 0, 16);
            mac = BytesToA32(last);
            return ct;
        }

        public static uint[] FileKey(uint[] ulKey, IList<uint[]> macs)
        {
            var acc = new uint[4];
            var key = A32ToBytes(new uint[] { ulKey[0], ulKey[1], ulKey[2], ulKey[3] });
            using (var t = Enc(key, CipherMode.ECB, null))
                foreach (var m in macs)
                {
                    for (int k = 0; k < 4; k++) acc[k] ^= m[k];
                    acc = BytesToA32(Run(t, A32ToBytes(acc)));
                }
            return new uint[] {
                ulKey[0] ^ ulKey[4], ulKey[1] ^ ulKey[5],
                ulKey[2] ^ acc[0] ^ acc[1], ulKey[3] ^ acc[2] ^ acc[3],
                ulKey[4], ulKey[5], acc[0] ^ acc[1], acc[2] ^ acc[3] };
        }

        // PBKDF2-SHA256, 100k iterations, salt = last 6 bytes of xh x3 (transferit.js createPassword).
        // Hand-rolled on HMACSHA256: the Rfc2898DeriveBytes ctors are compile errors on newer .NET (SYSLIB0060)
        // and the static Pbkdf2 method doesn't exist on .NET Framework.
        public static string DerivePassword(string xh, string password)
        {
            var x = UnB64(xh);
            var salt = new byte[22];
            for (int i = 0; i < 3; i++) Buffer.BlockCopy(x, x.Length - 6, salt, i * 6, 6);
            salt[21] = 1; // block index INT(1), big-endian; SHA-256 output = 32 bytes = exactly one block
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(password.Trim())))
            {
                var u = hmac.ComputeHash(salt);
                var t = (byte[])u.Clone();
                for (int i = 1; i < 100000; i++)
                {
                    u = hmac.ComputeHash(u);
                    for (int j = 0; j < 32; j++) t[j] ^= u[j];
                }
                return B64(t);
            }
        }
    }

    public class Uploader
    {
        const int OneMB = 1048576;
        readonly string url, path; readonly uint[] ulKey; readonly uint fileno; readonly int concurrency;
        public long Size; public long BytesAcked; public long BytesSent; public int[] MsgTypes = new int[256]; public byte[] Token; public List<uint[]> Macs; public string Error;
        readonly Queue<long[]> queue = new Queue<long[]>();
        readonly Dictionary<long, long> lengths = new Dictionary<long, long>();
        readonly SortedDictionary<long, uint[]> macs = new SortedDictionary<long, uint[]>();
        readonly TaskCompletionSource<bool> done = new TaskCompletionSource<bool>();
        readonly CancellationTokenSource cts = new CancellationTokenSource();
        FileStream fs;

        public Uploader(string url, string path, uint[] ulKey, uint fileno, int concurrency)
        {
            this.url = url; this.path = path; this.ulKey = ulKey; this.fileno = fileno; this.concurrency = concurrency;
            Size = new FileInfo(path).Length;
            // MEGA chunkmap: 128K, 256K, ... up to 1 MiB, then 1 MiB chunks
            long pos = 0, dp = 0; bool truncated = false;
            while (pos < Size)
            {
                long nominal = OneMB;
                if (dp < OneMB) { dp += 131072; nominal = dp; }
                long len = Math.Min(nominal, Size - pos);
                truncated = len < nominal;
                queue.Enqueue(new long[] { pos, len }); lengths[pos] = len; pos += len;
            }
            if (Size == 0 || !truncated) queue.Enqueue(new long[] { Size, 0 });
        }

        public Task Start() { return Task.Run(new Func<Task>(RunAsync)); }

        async Task RunAsync()
        {
            fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                int n = Math.Max(1, Math.Min(concurrency, queue.Count));
                var workers = new Task[n];
                for (int i = 0; i < n; i++) workers[i] = Worker();
                await Task.WhenAll(workers);
            }
            catch (Exception ex) { if (Error == null) Error = ex.GetBaseException().Message; }
            finally { fs.Dispose(); }
            if (Error == null && Token == null) Error = "upload ended without completion token";
            if (Error != null) throw new Exception(Error);
            Macs = new List<uint[]>(macs.Values);
        }

        void Fail(string msg) { lock (this) { if (Error == null) Error = msg; } done.TrySetResult(false); cts.Cancel(); }

        async Task Worker()
        {
            using (var ws = new ClientWebSocket())
            {
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
                try { await ws.ConnectAsync(new Uri(url), cts.Token); }
                catch (Exception ex) { Fail("WebSocket connect failed: " + ex.GetBaseException().Message); return; }
                var recv = RecvLoop(ws);
                try
                {
                    while (!done.Task.IsCompleted)
                    {
                        long[] chunk;
                        lock (queue) { if (queue.Count == 0) break; chunk = queue.Dequeue(); }
                        long pos = chunk[0]; int len = (int)chunk[1];
                        var data = new byte[len];
                        lock (fs)
                        {
                            fs.Position = pos; int read = 0;
                            while (read < len) { int r = fs.Read(data, read, len - read); if (r <= 0) throw new IOException("short read"); read += r; }
                        }
                        uint[] mac;
                        var ct = Core.EncryptChunk(data, ulKey, pos, out mac);
                        lock (macs) macs[pos] = mac;
                        var header = new byte[20];
                        BitConverter.GetBytes(fileno).CopyTo(header, 0);
                        BitConverter.GetBytes((ulong)pos).CopyTo(header, 4);
                        BitConverter.GetBytes((uint)len).CopyTo(header, 12);
                        uint crc = Core.Crc32(ct, 0, ct.Length, Core.Crc32(header, 0, 16, 0));
                        BitConverter.GetBytes(crc).CopyTo(header, 16);
                        await ws.SendAsync(new ArraySegment<byte>(header), WebSocketMessageType.Binary, true, cts.Token);
                        if (len > 0) await ws.SendAsync(new ArraySegment<byte>(ct), WebSocketMessageType.Binary, true, cts.Token);
                        Interlocked.Add(ref BytesSent, len);
                    }
                    await Task.WhenAny(done.Task, Task.Delay(120000));
                }
                catch (Exception ex) { if (!done.Task.IsCompleted) Fail(ex.GetBaseException().Message); }
                try { await Task.WhenAny(recv, Task.Delay(2000)); } catch { }
                try { ws.Abort(); } catch { }
            }
        }

        async Task RecvLoop(ClientWebSocket ws)
        {
            var buf = new byte[65536];
            var ms = new MemoryStream();
            try
            {
                while (ws.State == WebSocketState.Open && !done.Task.IsCompleted)
                {
                    var r = await ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token);
                    if (r.MessageType == WebSocketMessageType.Close) break;
                    ms.Write(buf, 0, r.Count);
                    if (!r.EndOfMessage) continue;
                    var msg = ms.ToArray(); ms.SetLength(0);
                    if (r.MessageType == WebSocketMessageType.Binary) Handle(msg);
                }
            }
            catch (Exception ex) { if (!done.Task.IsCompleted) Fail("WebSocket receive failed: " + ex.GetBaseException().Message); }
        }

        void Handle(byte[] m)
        {
            if (m.Length < 9) return;
            int bl = m.Length - 4;
            if (Core.Crc32(m, 0, bl, 0) != BitConverter.ToUInt32(m, bl)) { Fail("CRC mismatch on server message"); return; }
            if (bl < 14) return;
            int type = (sbyte)m[12];
            Interlocked.Increment(ref MsgTypes[type + 128]);
            long pos = (long)BitConverter.ToUInt64(m, 4);
            if (type < 0) { Fail("server signalled upload error type=" + type); return; }
            if (type == 1 || type == 7)
            {
                long l; lock (lengths) lengths.TryGetValue(pos, out l);
                Interlocked.Add(ref BytesAcked, l);
            }
            else if (type == 3) Fail("server reports chunk CRC failure at offset " + pos);
            else if (type == 4)
            {
                int tlen = m[13];
                var tok = new byte[tlen];
                Buffer.BlockCopy(m, 14, tok, 0, tlen);
                Token = tok;
                done.TrySetResult(true);
                cts.Cancel();   // release the other sockets' pending receives
            }
        }
    }
}
'@
    }
    $C = [TransferIt.Core]

    # ---------------------------------------------------------------- MEGA bt7 API
    $script:ApiBase = if ($env:TRANSFERIT_API) { $env:TRANSFERIT_API } else { 'https://bt7.api.mega.co.nz/' }
    $script:WsScheme = if ($env:TRANSFERIT_WS_SCHEME) { $env:TRANSFERIT_WS_SCHEME } else { 'wss' }
    $script:Seq = Get-Random -Maximum 1000000000
    $script:Sid = $null

    function Invoke-Mega([hashtable]$Payload) {
        $body = ConvertTo-Json -InputObject @($Payload) -Compress -Depth 10
        for ($attempt = 0; $attempt -lt 5; $attempt++) {
            $script:Seq++
            $url = "$($script:ApiBase)cs?id=$($script:Seq)"
            if ($script:Sid) { $url += "&sid=$($script:Sid)" }
            $wc = New-Object System.Net.WebClient
            $wc.Encoding = [Text.Encoding]::UTF8
            $wc.Headers['Content-Type'] = 'application/json'
            $wc.Headers['User-Agent'] = 'Mozilla/5.0 transferit-up.ps1'
            try { $text = $wc.UploadString($url, 'POST', $body) } finally { $wc.Dispose() }
            # wrap so PS 5.1 and 7 parse arrays the same way
            $r = (ConvertFrom-Json ('{"r":' + $text + '}')).r
            $code = $null
            if ($r -is [ValueType]) { $code = $r }
            elseif ($r -is [array] -and $r.Count -eq 1 -and $r[0] -is [ValueType]) { $code = $r[0] }
            if ($null -ne $code -and $code -lt 0) {
                if ($code -eq -3 -and $attempt -lt 4) { Start-Sleep -Seconds (1 + $attempt); continue }
                $names = @{ -2 = 'invalid arguments'; -3 = 'server busy'; -4 = 'rate limited'; -6 = 'too many requests'; -9 = 'not found'; -11 = 'access denied'; -15 = 'invalid session'; -17 = 'quota exceeded'; -18 = 'temporarily unavailable' }
                throw "MEGA API error $code ($($names[[int]$code])) on '$($Payload.a)'"
            }
            if ($r -is [array]) { $r = $r[0] }
            if ($r -is [array]) { return , $r }   # keep nested arrays intact
            return $r
        }
    }

    function New-EphemeralSession {
        $master = $C::RandA32(4); $pwKey = $C::RandA32(4); $ssc = $C::RandA32(4)
        $kEnc = $C::EcbEncrypt($C::A32ToBytes($pwKey), $C::A32ToBytes($master))
        $sscEnc = $C::EcbEncrypt($C::A32ToBytes($master), $C::A32ToBytes($ssc))
        $ts = [byte[]]($C::A32ToBytes($ssc) + $sscEnc)
        $user = Invoke-Mega @{ a = 'up'; k = $C::B64($kEnc); ts = $C::B64($ts) }
        if ($user -isnot [string]) { throw "unexpected 'up' reply: $user" }
        $res = Invoke-Mega @{ a = 'us'; user = $user }
        if (-not $res.tsid) { throw "unexpected 'us' reply" }
        $tsid = $C::UnB64($res.tsid)
        if (-not $env:TRANSFERIT_API) {
            $check = $C::B64($C::EcbEncrypt($C::A32ToBytes($master), [byte[]]$tsid[0..15]))
            if ($check -ne $C::B64([byte[]]$tsid[($tsid.Length - 16)..($tsid.Length - 1)])) { throw 'tsid verification failed' }
        }
        $script:Sid = $res.tsid
    }

    function Write-ProgressLine($name, [long]$sent, [long]$acked, [long]$total, [double]$secs, [bool]$inline) {
        $frac = if ($total) { [math]::Min(1.0, [double]$sent / $total) } else { 1 }
        $mbs = if ($secs -gt 0) { $sent / 1MB / $secs } else { 0 }
        $eta = if ($mbs -gt 0 -and $frac -lt 1) { [TimeSpan]::FromSeconds([int](($total - $sent) / 1MB / $mbs)).ToString() } else { '--:--:--' }
        $width = 25
        $bar = ('#' * [int]($frac * $width)).PadRight($width, '-')
        $line = "  [{0}] {1,3}%  {2:N1}/{3:N1} MB  {4:N1} MB/s  ETA {5}" -f $bar, [int]($frac * 100), ($sent / 1MB), ($total / 1MB), $mbs, $eta
        if ($inline) {
            $max = [Console]::WindowWidth - 1
            if ($line.Length -gt $max) { $line = $line.Substring(0, $max) }
            Write-Host ("`r" + $line.PadRight($max)) -NoNewline
        } else { Write-Host $line }
    }

    function ConvertTo-AttrJson($obj) { ConvertTo-Json -InputObject $obj -Compress }

    $allPaths = [System.Collections.Generic.List[string]]::new()
}

process {
    foreach ($p in $Path) { $allPaths.Add($p) }
}

end {
    # 'powershell.exe -File' with redirected stdin feeds the (empty) stdin as pipeline input, so the
    # process block never runs; fall back to the bound -Path in that case.
    if ($allPaths.Count -eq 0 -and $Path) { $allPaths.AddRange([string[]]$Path) }
    $links = [System.Collections.Generic.List[string]]::new()
    $failed = 0
    $fileno = 0
    $pools = $null

    foreach ($p in $allPaths) {
        $item = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
        if (-not $item) { Write-Warning "Not found, skipping: $p"; $failed++; continue }
        try {
            if (-not $script:Sid) { New-EphemeralSession; $pools = Invoke-Mega @{ a = 'usc' } }

            # collect files and sub-folders
            if ($item.PSIsContainer) {
                $root = $item.FullName.TrimEnd('\', '/')
                $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | Sort-Object FullName)
                $dirs = @(Get-ChildItem -LiteralPath $root -Recurse -Directory -Force |
                        ForEach-Object { $_.FullName.Substring($root.Length + 1).Replace('\', '/') } |
                        Sort-Object { ($_ -split '/').Count }, { $_ })
            } else {
                $root = $item.DirectoryName
                $files = @($item)
                $dirs = @()
            }
            if ($files.Count -eq 0) { throw "$($item.Name) contains no files" }
            $t = if ($Title) { $Title } else { $item.Name }
            $totalBytes = [long]0; foreach ($f in $files) { $totalBytes += $f.Length }

            Write-Host "`n>> Uploading $($item.Name)  ($($files.Count) file(s), $([math]::Round($totalBytes / 1MB, 1)) MB)" -ForegroundColor Cyan
            $sw = [Diagnostics.Stopwatch]::StartNew()

            # create transfer container
            $folderKey = $C::RandA32(4)
            $at = $C::B64($C::EncryptAttr((ConvertTo-AttrJson ([ordered]@{ name = $t; mtime = [long]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) })), $folderKey))
            $xn = Invoke-Mega @{ a = 'xn'; at = $at; k = $C::B64($C::A32ToBytes($folderKey)) }
            $xh = [string]$xn[0]; $rootH = [string]$xn[1]

            # sub-folders (parents first)
            $dirHandles = @{ '' = $rootH }
            foreach ($rel in $dirs) {
                $i = $rel.LastIndexOf('/')
                $parentRel = if ($i -ge 0) { $rel.Substring(0, $i) } else { '' }
                $name = $rel.Substring($i + 1)
                $fk = $C::RandA32(4)
                $res = Invoke-Mega @{ a = 'xp'; t = $dirHandles[$parentRel]; n = @(@{ t = 1; h = 'xxxxxxxx'; a = $C::B64($C::EncryptAttr((ConvertTo-AttrJson @{ n = $name }), $fk)); k = $C::B64($C::A32ToBytes($fk)) }) }
                $dirHandles[$rel] = [string]$res.f[0].h
            }

            # files
            $doneBytes = [long]0
            foreach ($f in $files) {
                $pool = $null
                foreach ($e in $pools) { if ($e.Count -ge 2 -and ($e.Count -lt 3 -or -not $e[2] -or $f.Length -le $e[2])) { $pool = $e; break } }
                if (-not $pool) { throw "no upload pool available" }
                $ulKey = $C::RandA32(6)
                $fileno++
                $up = New-Object TransferIt.Uploader ("$($script:WsScheme)://$($pool[0])/$($pool[1])"), $f.FullName, $ulKey, ([uint32]$fileno), $Concurrency
                $task = $up.Start()
                $interactive = -not [Console]::IsOutputRedirected
                $lastPrint = [datetime]::MinValue
                while (-not $task.IsCompleted) {
                    Start-Sleep -Milliseconds 250
                    if (-not $interactive -and ([datetime]::Now - $lastPrint).TotalSeconds -lt 10) { continue }
                    $lastPrint = [datetime]::Now
                    Write-ProgressLine $f.Name ($doneBytes + $up.BytesSent) ($doneBytes + $up.BytesAcked) $totalBytes $sw.Elapsed.TotalSeconds $interactive
                }
                if ($interactive) { Write-Host ("`r" + (' ' * ([Console]::WindowWidth - 1)) + "`r") -NoNewline }
                if ($env:TRANSFERIT_DEBUG) {
                    $types = for ($i = 0; $i -lt 256; $i++) { if ($up.MsgTypes[$i]) { "type$($i - 128)=$($up.MsgTypes[$i])" } }
                    Write-Host "[debug] $($f.Name): sent=$($up.BytesSent) acked=$($up.BytesAcked) server msgs: $($types -join ' ')"
                }
                if ($task.IsFaulted) { throw "upload of $($f.Name) failed: $($task.Exception.GetBaseException().Message)" }

                $fileKey = $C::FileKey($ulKey, $up.Macs)
                $relParent = ''
                if ($item.PSIsContainer) {
                    $relParent = $f.DirectoryName.TrimEnd('\', '/')
                    $relParent = if ($relParent.Length -gt $root.Length) { $relParent.Substring($root.Length + 1).Replace('\', '/') } else { '' }
                }
                $null = Invoke-Mega @{ a = 'xp'; t = $dirHandles[$relParent]; n = @(@{ t = 0; h = $C::B64($up.Token); a = $C::B64($C::EncryptAttr((ConvertTo-AttrJson @{ n = $f.Name }), $fileKey)); k = $C::B64($C::A32ToBytes($fileKey)) }) }
                $doneBytes += $f.Length
            }

            # transfer attributes
            if ($Message -or $Password -or $Sender -or $expirySeconds -or $MaxDownloads -or $NotifyExpiry) {
                $xm = @{ a = 'xm'; xh = $xh; t = $C::B64([Text.Encoding]::UTF8.GetBytes($t.Trim())) }
                if ($Message) { $xm.m = $C::B64([Text.Encoding]::UTF8.GetBytes($Message.Trim())) }
                if ($Sender) { $xm.se = $Sender.Trim() }
                if ($Password) { $xm.pw = $C::DerivePassword($xh, $Password) }
                if ($expirySeconds) { $xm.e = $expirySeconds }
                if ($NotifyExpiry) { $xm.en = 3 * 864000 }
                if ($MaxDownloads) { $xm.mc = $MaxDownloads }
                $null = Invoke-Mega $xm
            }
            foreach ($r in $Recipient) { $null = Invoke-Mega @{ a = 'xr'; xh = $xh; e = $r.Trim() } }
            $null = Invoke-Mega @{ a = 'xc'; xh = $xh }

            $url = "https://transfer.it/t/$xh"
            $links.Add($url)
            $secs = [math]::Max(0.1, $sw.Elapsed.TotalSeconds)
            Write-Host ("{0} -> {1}   ({2:N1}s, {3:N1} MB/s)" -f $item.Name, $url, $secs, ($totalBytes / 1MB / $secs)) -ForegroundColor Green
        } catch {
            if (-not [Console]::IsOutputRedirected) { Write-Host '' }
            Write-Warning "Upload failed for $($item.Name): $($_.Exception.Message)"
            $failed++
        }
    }

    if ($links.Count -gt 0) {
        if (-not $NoClipboard) {
            try {
                $links -join [Environment]::NewLine | Set-Clipboard
                Write-Host "`n$($links.Count) link(s) copied to clipboard." -ForegroundColor Green
            } catch { Write-Warning "Couldn't set clipboard: $($_.Exception.Message)" }
        }
        $links
    }
    if ($failed) { exit 1 }
}
