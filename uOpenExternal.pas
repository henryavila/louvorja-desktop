unit uOpenExternal;

{ Helpers for GET /api/open-external: URL/path policy, SSRF-safe HTTPS download,
  ZIP magic checks, and Zip-Slip-safe extraction. No VCL dependency. }

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs;

const
  OpenExtMaxDownloadBytes = 50 * 1024 * 1024; // 50 MB
  OpenExtMaxUncompressedBytes = 100 * 1024 * 1024;
  OpenExtMaxZipEntries = 500;

type
  TOpenExtDownloadResult = (
    odrOk,
    odrInvalidUrl,
    odrDnsBlocked,
    odrConnectFailed,
    odrHttpError,
    odrTooLarge,
    odrInvalidContent,
    odrIOError
  );

function NormalizeExternalUrlKey(const AUrl: string): string;
function IsIPv4Literal(const AHost: string): Boolean;
function IsDisallowedIPv4(const A, B, C, D: Integer): Boolean;
function IsDisallowedIPv4String(const AIP: string): Boolean;
function HostLooksDisallowed(const AHost: string): Boolean;
function PathEndsWithSljaOrLja(const APath: string): Boolean;
function IsAllowedExternalPresentationUrl(const AUrl: string): Boolean;
function HostResolvesOnlyToPublicIPv4(const AHost: string): Boolean;

function TryNormalizeLocalPresentationPath(const APath: string;
  out Normalized: string; out ErrorCode: string): Boolean;
function IsAllowedLocalPresentationPath(const APath: string;
  out Normalized: string; out ErrorCode: string): Boolean;

function FileHasZipMagic(const APath: string): Boolean;
function FileLooksLikeLja(const APath: string): Boolean;
function ValidateDownloadedPresentation(const APath, AUrl: string): Boolean;

function DownloadHttpsPresentation(const AUrl, ADestPath: string;
  out ErrCode: string;
  AMaxBytes: Int64 = OpenExtMaxDownloadBytes): TOpenExtDownloadResult;

function CachePathForExternalUrl(const ACacheDir, AUrl: string): string;

procedure SafeExtractSlja(const AZipPath, ADestDir: string);

function AcquireOpenExtCacheLock: TCriticalSection;

implementation

uses
  Winapi.Windows, Winapi.WinInet,
  System.IOUtils, System.Hash, System.Zip,
  IdStack, IdGlobal;

var
  GOpenExtCacheLock: TCriticalSection;

function AcquireOpenExtCacheLock: TCriticalSection;
begin
  Result := GOpenExtCacheLock;
end;

function NormalizeExternalUrlKey(const AUrl: string): string;
begin
  Result := LowerCase(Trim(AUrl));
end;

function IsIPv4Literal(const AHost: string): Boolean;
var
  Parts: TArray<string>;
  I, V: Integer;
begin
  Result := False;
  Parts := AHost.Split(['.']);
  if Length(Parts) <> 4 then
    Exit;
  for I := 0 to 3 do
  begin
    if Parts[I] = '' then
      Exit;
    if not TryStrToInt(Parts[I], V) then
      Exit;
    if (V < 0) or (V > 255) then
      Exit;
  end;
  Result := True;
end;

function IsDisallowedIPv4(const A, B, C, D: Integer): Boolean;
begin
  // 0.0.0.0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16,
  // 100.64/10 (CGNAT), 198.18/15, 224/4 multicast+, 255.255.255.255
  Result := True;
  if (A < 0) or (A > 255) or (B < 0) or (B > 255) or
     (C < 0) or (C > 255) or (D < 0) or (D > 255) then
    Exit;
  if A = 0 then Exit;
  if A = 10 then Exit;
  if A = 127 then Exit;
  if (A = 169) and (B = 254) then Exit;
  if (A = 172) and (B >= 16) and (B <= 31) then Exit;
  if (A = 192) and (B = 168) then Exit;
  if (A = 100) and (B >= 64) and (B <= 127) then Exit;
  if (A = 198) and ((B = 18) or (B = 19)) then Exit;
  if A >= 224 then Exit;
  Result := False;
end;

function IsDisallowedIPv4String(const AIP: string): Boolean;
var
  Parts: TArray<string>;
  A, B, C, D: Integer;
begin
  Result := True;
  Parts := Trim(AIP).Split(['.']);
  if Length(Parts) <> 4 then
    Exit;
  if not TryStrToInt(Parts[0], A) then Exit;
  if not TryStrToInt(Parts[1], B) then Exit;
  if not TryStrToInt(Parts[2], C) then Exit;
  if not TryStrToInt(Parts[3], D) then Exit;
  Result := IsDisallowedIPv4(A, B, C, D);
end;

function HostLooksDisallowed(const AHost: string): Boolean;
var
  Host: string;
begin
  Result := True;
  Host := LowerCase(Trim(AHost));
  if Host = '' then Exit;
  if (Host = 'localhost') or (Host = '::1') then Exit;
  if Host.EndsWith('.local') then Exit;
  if (Length(Host) > 0) and (Host[1] = '[') then Exit; // IPv6 literal

  // Reject all IPv4 literals — only DNS hostnames (avoids weird IP forms / SNI issues)
  if IsIPv4Literal(Host) then
    Exit;

  // Hostname must contain a dot (reject single-label weirdness except we already blocked localhost)
  if Pos('.', Host) = 0 then
    Exit;

  Result := False;
end;

function PathEndsWithSljaOrLja(const APath: string): Boolean;
var
  P: string;
  Q: Integer;
begin
  P := APath;
  Q := Pos('?', P);
  if Q > 0 then
    P := Copy(P, 1, Q - 1);
  Q := Pos('#', P);
  if Q > 0 then
    P := Copy(P, 1, Q - 1);
  P := LowerCase(P);
  Result := P.EndsWith('.slja') or P.EndsWith('.lja');
end;

function IsAllowedExternalPresentationUrl(const AUrl: string): Boolean;
var
  S, Host, PathPart: string;
  P: Integer;
begin
  Result := False;
  S := Trim(AUrl);
  if S = '' then
    Exit;
  if not S.StartsWith('https://', True) then
    Exit;

  Delete(S, 1, 8);
  if Pos('@', S) > 0 then
    Exit;

  P := Pos('/', S);
  if P > 0 then
  begin
    Host := Copy(S, 1, P - 1);
    PathPart := Copy(S, P, MaxInt);
  end
  else
  begin
    Host := S;
    PathPart := '';
  end;

  P := Pos(':', Host);
  if P > 0 then
    Host := Copy(Host, 1, P - 1);

  if not PathEndsWithSljaOrLja(PathPart) then
    Exit;
  if HostLooksDisallowed(Host) then
    Exit;

  Result := True;
end;

function HostResolvesOnlyToPublicIPv4(const AHost: string): Boolean;
var
  LIP: string;
begin
  Result := False;
  if HostLooksDisallowed(AHost) then
    Exit;

  TIdStack.IncUsage;
  try
    try
      // Indy returns one A record. Combined with INTERNET_FLAG_NO_AUTO_REDIRECT
      // this blocks the common SSRF cases (literal private + DNS→private).
      LIP := GStack.ResolveHost(AHost, Id_IPv4);
    except
      Exit;
    end;
    if (LIP = '') or IsDisallowedIPv4String(LIP) then
      Exit;

    // Second lookup shrinks the DNS-rebinding window
    try
      LIP := GStack.ResolveHost(AHost, Id_IPv4);
    except
      Exit;
    end;
    if (LIP = '') or IsDisallowedIPv4String(LIP) then
      Exit;

    Result := True;
  finally
    TIdStack.DecUsage;
  end;
end;

function ExtractUrlHost(const AUrl: string): string;
var
  S: string;
  P: Integer;
begin
  Result := '';
  S := Trim(AUrl);
  if not S.StartsWith('https://', True) then
    Exit;
  Delete(S, 1, 8);
  P := Pos('@', S);
  if P > 0 then
    Exit;
  P := Pos('/', S);
  if P > 0 then
    S := Copy(S, 1, P - 1);
  P := Pos(':', S);
  if P > 0 then
    S := Copy(S, 1, P - 1);
  Result := LowerCase(Trim(S));
end;

function TryNormalizeLocalPresentationPath(const APath: string;
  out Normalized: string; out ErrorCode: string): Boolean;
var
  Expanded, Ext: string;
begin
  Result := False;
  Normalized := '';
  ErrorCode := 'INVALID_PATH';
  Expanded := Trim(APath);
  if Expanded = '' then
  begin
    ErrorCode := 'MISSING_PATH';
    Exit;
  end;

  if Expanded.StartsWith('file:///', True) then
    Delete(Expanded, 1, 8)
  else if Expanded.StartsWith('file://', True) then
  begin
    // file://host/... is rejected (not a plain local path)
    ErrorCode := 'INVALID_PATH';
    Exit;
  end;

  Expanded := StringReplace(Expanded, '/', '\', [rfReplaceAll]);
  Expanded := ExpandFileName(Expanded);

  if Length(Expanded) < 3 then
    Exit;

  // Drive path only — UNC forbidden (NTLM / remote open)
  if Expanded.StartsWith('\\') then
  begin
    ErrorCode := 'UNC_FORBIDDEN';
    Exit;
  end;
  if not ((Expanded[2] = ':') and (Expanded[3] = '\')) then
    Exit;

  if Pos('\..\', Expanded) > 0 then
    Exit;

  Ext := LowerCase(ExtractFileExt(Expanded));
  if (Ext <> '.slja') and (Ext <> '.lja') then
  begin
    ErrorCode := 'BAD_EXTENSION';
    Exit;
  end;

  Normalized := Expanded;
  ErrorCode := '';
  Result := True;
end;

function IsAllowedLocalPresentationPath(const APath: string;
  out Normalized: string; out ErrorCode: string): Boolean;
begin
  Result := TryNormalizeLocalPresentationPath(APath, Normalized, ErrorCode);
  if not Result then
    Exit;
  if not FileExists(Normalized) then
  begin
    Normalized := '';
    ErrorCode := 'NOT_FOUND';
    Result := False;
  end;
end;

function FileHasZipMagic(const APath: string): Boolean;
var
  F: TFileStream;
  B: array[0..3] of Byte;
begin
  Result := False;
  if not FileExists(APath) then
    Exit;
  F := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    if F.Size < 4 then
      Exit;
    if F.Read(B, 4) <> 4 then
      Exit;
    // PK\x03\x04 local file, PK\x05\x06 empty, PK\x07\x08 spanned
    Result := (B[0] = $50) and (B[1] = $4B) and
      (B[2] in [$03, $05, $07]) and (B[3] in [$04, $06, $08]);
  finally
    F.Free;
  end;
end;

function FileLooksLikeLja(const APath: string): Boolean;
var
  Sl: TStringList;
  Head: string;
begin
  Result := False;
  if not FileExists(APath) then
    Exit;
  Sl := TStringList.Create;
  try
    try
      Sl.LoadFromFile(APath, TEncoding.UTF8);
    except
      try
        Sl.LoadFromFile(APath);
      except
        Exit;
      end;
    end;
    Head := LowerCase(Sl.Text);
    Result := (Pos('[geral]', Head) > 0) and (Pos('slides', Head) > 0);
  finally
    Sl.Free;
  end;
end;

function ExtFromUrlPath(const AUrl: string): string;
var
  S, PathPart: string;
  P: Integer;
begin
  Result := '.slja';
  S := Trim(AUrl);
  if S.StartsWith('https://', True) then
    Delete(S, 1, 8);
  P := Pos('/', S);
  if P > 0 then
    PathPart := Copy(S, P, MaxInt)
  else
    PathPart := '';
  P := Pos('?', PathPart);
  if P > 0 then
    PathPart := Copy(PathPart, 1, P - 1);
  P := Pos('#', PathPart);
  if P > 0 then
    PathPart := Copy(PathPart, 1, P - 1);
  PathPart := LowerCase(PathPart);
  if PathPart.EndsWith('.lja') then
    Result := '.lja';
end;

function ValidateDownloadedPresentation(const APath, AUrl: string): Boolean;
begin
  if ExtFromUrlPath(AUrl) = '.lja' then
    Result := FileLooksLikeLja(APath)
  else
    Result := FileHasZipMagic(APath);
end;

function CachePathForExternalUrl(const ACacheDir, AUrl: string): string;
begin
  Result := IncludeTrailingPathDelimiter(ACacheDir) +
    LowerCase(THashMD5.GetHashString(NormalizeExternalUrlKey(AUrl))) +
    ExtFromUrlPath(AUrl);
end;

function DownloadHttpsPresentation(const AUrl, ADestPath: string;
  out ErrCode: string;
  AMaxBytes: Int64): TOpenExtDownloadResult;
const
  BufferSize = 8192;
  INTERNET_FLAG_RELOAD = $80000000;
  INTERNET_FLAG_NO_CACHE_WRITE = $04000000;
  INTERNET_FLAG_SECURE = $00800000;
  INTERNET_FLAG_NO_AUTO_REDIRECT = $00200000;
  INTERNET_OPTION_CONNECT_TIMEOUT = 2;
  INTERNET_OPTION_RECEIVE_TIMEOUT = 6;
  INTERNET_OPTION_SEND_TIMEOUT = 5;
var
  Host: string;
  hSession, hURL: HINTERNET;
  Buffer: array[0..BufferSize - 1] of Byte;
  BufferLen: DWORD;
  StatusCode, StatusLen, Index: DWORD;
  Total: Int64;
  F: TFileStream;
  TimeoutMs: DWORD;
  Flags: DWORD;
begin
  ErrCode := 'DOWNLOAD_FAILED';
  Result := odrInvalidUrl;

  if not IsAllowedExternalPresentationUrl(AUrl) then
  begin
    ErrCode := 'INVALID_URL';
    Exit;
  end;

  Host := ExtractUrlHost(AUrl);
  if (Host = '') or HostLooksDisallowed(Host) then
  begin
    ErrCode := 'INVALID_URL';
    Exit(odrInvalidUrl);
  end;

  if not HostResolvesOnlyToPublicIPv4(Host) then
  begin
    ErrCode := 'DNS_BLOCKED';
    Exit(odrDnsBlocked);
  end;

  if FileExists(ADestPath) then
    DeleteFile(ADestPath);

  hSession := InternetOpen(PChar('LouvorJA'), INTERNET_OPEN_TYPE_PRECONFIG, nil, nil, 0);
  if hSession = nil then
  begin
    ErrCode := 'CONNECT_FAILED';
    Exit(odrConnectFailed);
  end;
  try
    TimeoutMs := 30000;
    InternetSetOption(hSession, INTERNET_OPTION_CONNECT_TIMEOUT, @TimeoutMs, SizeOf(TimeoutMs));
    InternetSetOption(hSession, INTERNET_OPTION_RECEIVE_TIMEOUT, @TimeoutMs, SizeOf(TimeoutMs));
    InternetSetOption(hSession, INTERNET_OPTION_SEND_TIMEOUT, @TimeoutMs, SizeOf(TimeoutMs));

    Flags := INTERNET_FLAG_NO_AUTO_REDIRECT or INTERNET_FLAG_SECURE or
      INTERNET_FLAG_RELOAD or INTERNET_FLAG_NO_CACHE_WRITE;
    hURL := InternetOpenUrl(hSession, PChar(AUrl), nil, 0, Flags, 0);
    if hURL = nil then
    begin
      ErrCode := 'CONNECT_FAILED';
      Exit(odrConnectFailed);
    end;
    try
      StatusCode := 0;
      StatusLen := SizeOf(StatusCode);
      Index := 0;
      if not HttpQueryInfo(hURL, HTTP_QUERY_STATUS_CODE or HTTP_QUERY_FLAG_NUMBER,
        @StatusCode, StatusLen, Index) then
      begin
        ErrCode := 'HTTP_ERROR';
        Exit(odrHttpError);
      end;
      if (StatusCode < 200) or (StatusCode > 299) then
      begin
        ErrCode := 'HTTP_ERROR';
        Exit(odrHttpError);
      end;

      ForceDirectories(ExtractFilePath(ADestPath));
      F := TFileStream.Create(ADestPath, fmCreate);
      try
        Total := 0;
        repeat
          BufferLen := 0;
          if not InternetReadFile(hURL, @Buffer[0], SizeOf(Buffer), BufferLen) then
          begin
            ErrCode := 'IO_ERROR';
            Result := odrIOError;
            Break;
          end;
          if BufferLen = 0 then
          begin
            Result := odrOk;
            Break;
          end;
          Total := Total + BufferLen;
          if Total > AMaxBytes then
          begin
            ErrCode := 'FILE_TOO_LARGE';
            Result := odrTooLarge;
            Break;
          end;
          F.WriteBuffer(Buffer[0], BufferLen);
        until False;
      finally
        F.Free;
      end;

      if Result <> odrOk then
      begin
        if FileExists(ADestPath) then
          DeleteFile(ADestPath);
        Exit;
      end;

      if (not FileExists(ADestPath)) or (TFile.GetSize(ADestPath) <= 0) then
      begin
        if FileExists(ADestPath) then
          DeleteFile(ADestPath);
        ErrCode := 'INVALID_CONTENT';
        Exit(odrInvalidContent);
      end;

      if not ValidateDownloadedPresentation(ADestPath, AUrl) then
      begin
        DeleteFile(ADestPath);
        ErrCode := 'INVALID_CONTENT';
        Exit(odrInvalidContent);
      end;

      // Re-check DNS after download to reduce rebinding window
      if not HostResolvesOnlyToPublicIPv4(Host) then
      begin
        DeleteFile(ADestPath);
        ErrCode := 'DNS_BLOCKED';
        Exit(odrDnsBlocked);
      end;

      ErrCode := '';
      Result := odrOk;
    finally
      InternetCloseHandle(hURL);
    end;
  finally
    InternetCloseHandle(hSession);
  end;
end;

function IsSafeZipEntryName(const AEntry, ADestDir: string; out FullPath: string): Boolean;
var
  Name, DestRoot, Combined: string;
begin
  Result := False;
  FullPath := '';
  Name := StringReplace(AEntry, '/', '\', [rfReplaceAll]);
  Name := Trim(Name);
  if Name = '' then
    Exit;
  if Name.StartsWith('\') or Name.StartsWith('/') then
    Exit;
  if Pos(':', Name) > 0 then
    Exit;
  if Pos('..', Name) > 0 then
    Exit;
  if Name.StartsWith('\\') then
    Exit;

  DestRoot := IncludeTrailingPathDelimiter(TPath.GetFullPath(ADestDir));
  Combined := TPath.GetFullPath(TPath.Combine(DestRoot, Name));
  if not Combined.StartsWith(DestRoot, True) then
    Exit;
  FullPath := Combined;
  Result := True;
end;

procedure SafeExtractSlja(const AZipPath, ADestDir: string);
var
  Zip: TZipFile;
  I: Integer;
  EntryName, FullPath, LocalName: string;
  Header: TZipHeader;
  Stream: TStream;
  OutFile: TFileStream;
  TotalUncompressed: Int64;
  FoundSlides: Boolean;
begin
  if not FileHasZipMagic(AZipPath) then
    raise Exception.Create('Arquivo .slja inválido (não é ZIP)');

  ForceDirectories(ADestDir);
  Zip := TZipFile.Create;
  try
    Zip.Open(AZipPath, zmRead);
    if Zip.FileCount > OpenExtMaxZipEntries then
      raise Exception.Create('Arquivo .slja tem entradas demais');

    FoundSlides := False;
    TotalUncompressed := 0;
    for I := 0 to Zip.FileCount - 1 do
    begin
      EntryName := Zip.FileNames[I];
      LocalName := LowerCase(StringReplace(EntryName, '/', '\', [rfReplaceAll]));
      if (LocalName = 'slides.lja') or LocalName.EndsWith('\slides.lja') then
        FoundSlides := True;

      if not IsSafeZipEntryName(EntryName, ADestDir, FullPath) then
        raise Exception.Create('Entrada ZIP insegura: ' + EntryName);

      if (EntryName.EndsWith('/')) or (EntryName.EndsWith('\')) then
      begin
        ForceDirectories(FullPath);
        Continue;
      end;

      Zip.Read(I, Stream, Header);
      try
        TotalUncompressed := TotalUncompressed + Int64(Header.UncompressedSize);
        if TotalUncompressed > OpenExtMaxUncompressedBytes then
          raise Exception.Create('Arquivo .slja descompactado excede o limite');

        ForceDirectories(ExtractFilePath(FullPath));
        OutFile := TFileStream.Create(FullPath, fmCreate);
        try
          if Stream.Size > 0 then
            OutFile.CopyFrom(Stream, Stream.Size);
        finally
          OutFile.Free;
        end;
      finally
        Stream.Free;
      end;
    end;

    if not FoundSlides then
      raise Exception.Create('Arquivo .slja sem slides.lja');
  finally
    Zip.Free;
  end;
end;

initialization
  GOpenExtCacheLock := TCriticalSection.Create;

finalization
  GOpenExtCacheLock.Free;

end.
