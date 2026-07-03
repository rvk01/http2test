unit http2send;

{
  http2send.pas - MINIMAL HTTP/2 client for the Ararat Synapse library.

  SCOPE / LIMITATIONS (read this before using):
  - Single HTTP/2 stream per connection (stream id 1). No real multiplexing.
  - No flow-control window management beyond accepting the server's initial
    SETTINGS (we never send enough DATA to need it for a simple GET).
  - HPACK: static table (all 61 entries) + literal-header encoding for
    what we send (no Huffman encoding on send, no dynamic-table updates
    on send). On receive: full RFC 7541 Appendix B Huffman decoding via
    hpack_huffman.pas, correct prefix-bit widths for all literal types,
    all 61 static-table entries for names. Dynamic-table entries by index
    are NOT tracked; a first response on a fresh connection from common
    servers (nginx, Caddy, Go net/http, Apache) avoids them.
  - GET only, no request body. CONTINUATION frames are accumulated before
    HPACK decode (required for headers split across multiple frames).
  - Requires a Synapse SSL plugin that can do ALPN with "h2" and report the
    negotiated protocol back. Stock ssl_openssl.pas in Synapse does NOT
    expose ALPN. This unit uses ssl_openssl3.pas which has been patched
    to add SSL3SetRequestALPN / SSL3GetNegotiatedALPN free functions that
    wrap the OpenSSL SSL_CTX_set_alpn_protos / SSL_get0_alpn_selected calls.
    No other SSL plugin will work without a similar patch.
  - No PRIORITY, PUSH_PROMISE handling beyond "read and discard".
  - Error handling is minimal; this is meant to be read, extended, and
    hardened, not dropped into production as-is.

  Usage:
    h := THTTP2Send.Create;
    try
      if h.HTTPMethod('GET', 'https://example.com/') then
        WriteLn(h.Headers.Text);
    finally
      h.Free;
    end;
}

interface

uses
  SysUtils, Classes, blcksock, synsock, ssl_openssl3,
  synautil, hpack_huffman;

const
  H2_PREFACE: AnsiString =
    'PRI * HTTP/2.0'#13#10#13#10'SM'#13#10#13#10;

  // frame types
  FT_DATA          = $0;
  FT_HEADERS       = $1;
  FT_PRIORITY      = $2;
  FT_RST_STREAM    = $3;
  FT_SETTINGS      = $4;
  FT_PUSH_PROMISE  = $5;
  FT_PING          = $6;
  FT_GOAWAY        = $7;
  FT_WINDOW_UPDATE = $8;
  FT_CONTINUATION  = $9;

  // HEADERS / DATA flags
  FLAG_END_STREAM  = $1;
  FLAG_END_HEADERS = $4;
  FLAG_ACK         = $1; // for SETTINGS / PING

type
  TH2Frame = record
    Length: Cardinal;   // 24-bit
    FType: Byte;
    Flags: Byte;
    StreamID: Cardinal; // 31-bit (top bit reserved)
    Payload: AnsiString;
  end;

  THTTP2Send = class
  private
    FSock: TTCPBlockSocket;
    FHeaders: TStringList;        // response headers, "Name: Value" lines
    FDocument: TMemoryStream;
    FResultCode: Integer;
    FTimeout: Integer;
    procedure WriteFrame(FType, Flags: Byte; StreamID: Cardinal; const Payload: AnsiString);
    function ReadFrame(out Frame: TH2Frame): Boolean;
    function HpackEncodeRequestHeaders(const Method, Authority, Path, Scheme: AnsiString): AnsiString;
    procedure HpackDecodeInto(const Block: AnsiString; List: TStringList);
    function HuffmanDecode(const s: AnsiString): AnsiString;
    function ReadVarInt(const s: AnsiString; var Pos: Integer; PrefixBits: Byte; FirstByte: Byte): Int64;
  public
    constructor Create;
    destructor Destroy; override;
    // returns True on success (any HTTP response received), False on
    // connection/protocol failure. Check ResultCode for the HTTP status.
    function HTTPMethod(const Method, URL: AnsiString): Boolean;
    property Headers: TStringList read FHeaders;
    property Document: TMemoryStream read FDocument;
    property ResultCode: Integer read FResultCode;
    property Timeout: Integer read FTimeout write FTimeout;
  end;

implementation

{ ---------- construction ---------- }

constructor THTTP2Send.Create;
begin
  inherited Create;
  FHeaders := TStringList.Create;
  FDocument := TMemoryStream.Create;
  FTimeout := 30000;
end;

destructor THTTP2Send.Destroy;
begin
  FHeaders.Free;
  FDocument.Free;
  inherited Destroy;
end;

{ ---------- frame I/O ---------- }

procedure THTTP2Send.WriteFrame(FType, Flags: Byte; StreamID: Cardinal;
  const Payload: AnsiString);
var
  hdr: AnsiString;
  len: Cardinal;
begin
  len := Length(Payload);
  SetLength(hdr, 9);
  hdr[1] := AnsiChar((len shr 16) and $FF);
  hdr[2] := AnsiChar((len shr 8) and $FF);
  hdr[3] := AnsiChar(len and $FF);
  hdr[4] := AnsiChar(FType);
  hdr[5] := AnsiChar(Flags);
  hdr[6] := AnsiChar((StreamID shr 24) and $7F); // top bit reserved = 0
  hdr[7] := AnsiChar((StreamID shr 16) and $FF);
  hdr[8] := AnsiChar((StreamID shr 8) and $FF);
  hdr[9] := AnsiChar(StreamID and $FF);
  FSock.SendString(hdr);
  if Payload <> '' then
    FSock.SendString(Payload);
end;

function THTTP2Send.ReadFrame(out Frame: TH2Frame): Boolean;
var
  hdr: AnsiString;
begin
  Result := False;
  hdr := FSock.RecvBufferStr(9, FTimeout);
  if FSock.LastError <> 0 then
    Exit;
  if Length(hdr) < 9 then
    Exit;
  Frame.Length := (Byte(hdr[1]) shl 16) or (Byte(hdr[2]) shl 8) or Byte(hdr[3]);
  Frame.FType := Byte(hdr[4]);
  Frame.Flags := Byte(hdr[5]);
  Frame.StreamID := ((Byte(hdr[6]) and $7F) shl 24) or (Byte(hdr[7]) shl 16) or
                     (Byte(hdr[8]) shl 8) or Byte(hdr[9]);
  if Frame.Length > 0 then
  begin
    Frame.Payload := FSock.RecvBufferStr(Frame.Length, FTimeout);
    if FSock.LastError <> 0 then
      Exit;
  end
  else
    Frame.Payload := '';
  Result := True;
end;

{ ---------- HPACK (minimal) ----------
  Static table indices we actually use for a basic GET, per RFC 7541 ��A.
  We encode as "literal header field with incremental indexing - new name"
  or "with indexed name" for :method/:scheme which have fixed common
  values, all WITHOUT Huffman coding the value (simpler, valid, just less
  compact on the wire). }

function HpackLiteralIndexedName(NameIndex: Byte; const Value: AnsiString): AnsiString;
var
  v: AnsiString;
begin
  // 0x40 | index, with 6-bit prefix; assumes NameIndex < 63
  Result := AnsiChar($40 or (NameIndex and $3F));
  v := Value;
  // length byte (no Huffman, top bit 0), assumes Length(v) < 127
  Result := Result + AnsiChar(Length(v) and $7F) + v;
end;

function HpackLiteralNewName(const Name, Value: AnsiString): AnsiString;
begin
  // 0x40 = literal with incremental indexing, new name (index 0)
  Result := AnsiChar($40);
  Result := Result + AnsiChar(Length(Name) and $7F) + Name;
  Result := Result + AnsiChar(Length(Value) and $7F) + Value;
end;

function THTTP2Send.HpackEncodeRequestHeaders(const Method, Authority, Path,
  Scheme: AnsiString): AnsiString;
begin
  // Static table indices (RFC 7541 Appendix A): 2=:method GET, 3=:method POST,
  // 4=:path /, 6=:scheme http, 7=:scheme https, 1=:authority
  Result := '';
  if Scheme = 'https' then
    Result := Result + AnsiChar($87) // indexed field, index 7 (:scheme https)
  else
    Result := Result + AnsiChar($86); // index 6 (:scheme http)

  if Method = 'GET' then
    Result := Result + AnsiChar($82) // indexed field, index 2 (:method GET)
  else
    Result := Result + HpackLiteralIndexedName(2, Method); // override value

  Result := Result + HpackLiteralIndexedName(1, Authority);  // :authority
  Result := Result + HpackLiteralIndexedName(4, Path);       // :path
  Result := Result + HpackLiteralNewName('user-agent', 'synapse-http2/0.1');
  Result := Result + HpackLiteralNewName('accept', '*/*');
end;

// Reads an HPACK integer with the given prefix bit count, given the first
// byte's low bits already isolated by caller via mask; FirstByte should be
// the raw first byte (prefix bits = PrefixBits).
function THTTP2Send.ReadVarInt(const s: AnsiString; var Pos: Integer;
  PrefixBits: Byte; FirstByte: Byte): Int64;
var
  mask: Byte;
  shift: Integer;
  b: Byte;
begin
  mask := (1 shl PrefixBits) - 1;
  Result := FirstByte and mask;
  if Result < mask then
    Exit; // value fit in the prefix
  shift := 0;
  repeat
    Inc(Pos);
    if Pos > Length(s) then
      Exit; // truncated, bail with what we have
    b := Byte(s[Pos]);
    Result := Result + Int64(b and $7F) shl shift;
    Inc(shift, 7);
  until (b and $80) = 0;
end;

// RFC 7541 Appendix B Huffman decoder - delegates to hpack_huffman.pas
// which implements the full canonical decode tree validated against the
// Go standard library reference table.
function THTTP2Send.HuffmanDecode(const s: AnsiString): AnsiString;
begin
  Result := HpackHuffmanDecode(s);
end;

procedure THTTP2Send.HpackDecodeInto(const Block: AnsiString; List: TStringList);
const
  // Complete RFC 7541 Appendix A static table (61 entries, 1-based).
  StaticName: array[1..61] of AnsiString = (
    ':authority',                  // 1
    ':method',                     // 2  GET
    ':method',                     // 3  POST
    ':path',                       // 4  /
    ':path',                       // 5  /index.html
    ':scheme',                     // 6  http
    ':scheme',                     // 7  https
    ':status',                     // 8  200
    ':status',                     // 9  204
    ':status',                     // 10 206
    ':status',                     // 11 304
    ':status',                     // 12 400
    ':status',                     // 13 404
    ':status',                     // 14 500
    'accept-charset',              // 15
    'accept-encoding',             // 16
    'accept-language',             // 17
    'accept-ranges',               // 18
    'accept',                      // 19
    'access-control-allow-origin', // 20
    'age',                         // 21
    'allow',                       // 22
    'authorization',               // 23
    'cache-control',               // 24
    'content-disposition',         // 25
    'content-encoding',            // 26
    'content-language',            // 27
    'content-length',              // 28
    'content-location',            // 29
    'content-range',               // 30
    'content-type',                // 31
    'cookie',                      // 32
    'date',                        // 33
    'etag',                        // 34
    'expect',                      // 35
    'expires',                     // 36
    'from',                        // 37
    'host',                        // 38
    'if-match',                    // 39
    'if-modified-since',           // 40
    'if-none-match',               // 41
    'if-range',                    // 42
    'if-unmodified-since',         // 43
    'last-modified',               // 44
    'link',                        // 45
    'location',                    // 46
    'max-forwards',                // 47
    'proxy-authenticate',          // 48
    'proxy-authorization',         // 49
    'range',                       // 50
    'referer',                     // 51
    'refresh',                     // 52
    'retry-after',                 // 53
    'server',                      // 54
    'set-cookie',                  // 55
    'strict-transport-security',   // 56
    'transfer-encoding',           // 57
    'user-agent',                  // 58
    'vary',                        // 59
    'via',                         // 60
    'www-authenticate'             // 61
  );
var
  i: Integer;
  b: Byte;
  idx: Int64;
  name, value: AnsiString;

  // Read one HPACK string: Huffman-flag + 7-bit length + data.
  // Advances i past the string bytes. Returns '' on truncation.
  function ReadString: AnsiString;
  var slen: Int64; sh: Boolean; sb: Byte;
  begin
    Result := '';
    if i > Length(Block) then Exit;
    sb   := Byte(Block[i]);
    sh   := (sb and $80) <> 0;
    slen := ReadVarInt(Block, i, 7, sb);
    Inc(i);
    if (slen <= 0) or (i + slen - 1 > Length(Block)) then Exit;
    Result := Copy(Block, i, slen);
    if sh then Result := HuffmanDecode(Result);
    Inc(i, slen);
  end;

begin
  i := 1;
  while i <= Length(Block) do
  begin
    b := Byte(Block[i]);

    if (b and $80) <> 0 then
    begin
      // Indexed Header Field (RFC 7541 s6.1): 1xxxxxxx  7-bit index.
      idx := ReadVarInt(Block, i, 7, b);
      Inc(i);
      if (idx >= 1) and (idx <= 61) then
        List.Add(StaticName[idx] + ': (static-indexed)')
      else
        List.Add('(dyn-indexed-' + IntToStr(idx) + ')');
    end
    else if (b and $40) <> 0 then
    begin
      // Literal with Incremental Indexing (RFC 7541 s6.2.1): 01xxxxxx  6-bit name-index.
      idx := ReadVarInt(Block, i, 6, b);
      Inc(i);
      if idx = 0 then
        name := ReadString
      else if (idx >= 1) and (idx <= 61) then
        name := StaticName[idx]
      else
        name := '(dyn-' + IntToStr(idx) + ')';
      value := ReadString;
      List.Add(name + ': ' + value);
    end
    else if (b and $20) <> 0 then
    begin
      // Dynamic Table Size Update (RFC 7541 s6.3): 001xxxxx  5-bit new max.
      // We don't maintain a dynamic table so just consume and ignore.
      ReadVarInt(Block, i, 5, b);
      Inc(i);
    end
    else
    begin
      // Literal Without Indexing / Never Indexed (RFC 7541 s6.2.2 / s6.2.3):
      // 0000xxxx or 0001xxxx  4-bit name-index.
      idx := ReadVarInt(Block, i, 4, b);
      Inc(i);
      if idx = 0 then
        name := ReadString
      else if (idx >= 1) and (idx <= 61) then
        name := StaticName[idx]
      else
        name := '(dyn-' + IntToStr(idx) + ')';
      value := ReadString;
      List.Add(name + ': ' + value);
    end;
  end;
end;


{ ---------- main request ---------- }

function THTTP2Send.HTTPMethod(const Method, URL: AnsiString): Boolean;
var
  prot, user, pass, host, port, path, para: AnsiString;
  headerBlock: AnsiString;
  frame: TH2Frame;
  gotEndStream: Boolean;
  negotiatedProto: AnsiString;
  pendingHdrBlock: AnsiString;
  pendingEndStream: Boolean;
  windowIncrement: Integer;
  wuPayload: AnsiString;
  statusLine: AnsiString;
  decoded: TStringList;
  j: Integer;
begin
  Result := False;
  FHeaders.Clear;
  FDocument.Clear;
  FResultCode := 0;

  ParseURL(URL, prot, user, pass, host, port, path, para);
  if (port = '') or (port = '0') then
    if LowerCase(prot) = 'https' then port := '443' else port := '80';
  path := path + para;
  if path = '' then path := '/';

  if LowerCase(prot) <> 'https' then
  begin
    // h2c (cleartext) negotiation is out of scope for this minimal demo -
    // virtually nothing in the wild speaks it anymore anyway.
    raise Exception.Create('http2send: only https:// (h2 via ALPN) is supported');
  end;

  FSock := TTCPBlockSocket.Create;
  try
    FSock.SSL.SSLType := LT_TLSv1_2; // TLS 1.2 minimum; server may negotiate 1.3

    FSock.CloseSocket;
    FSock.Bind(cAnyHost, cAnyPort);
    if FSock.LastError <> 0 then
      Exit;

    // Set ALPN *before* Connect so OpenSSL includes it in the ClientHello.
    // SSL3SetRequestALPN / SSL3GetNegotiatedALPN are free functions in
    // ssl_openssl3.pas that handle the ssl plugin cast internally.

    // if not SSL3SetRequestALPN(FSock.SSL, #8'http/1.1') then
    if not SSL3SetRequestALPN(FSock.SSL, #2'h2') then    // only h2
      raise Exception.Create(
        'http2send: ssl_openssl3 plugin required (SSL3SetRequestALPN returned False). '
        + 'Ensure ssl_openssl3 is in your project uses and no other SSL plugin '
        + 'is registered before it.');

    FSock.Connect(host, port);
    if FSock.LastError <> 0 then
      Exit;

    // You must explicitly call this to do the SSL/TLS handshake
    // actual FRequestALPN is done in SSL.Connect->Prepare, FNegotiatedALPN set in SSL.Connect

    FSock.SSL.SNIHost := host;
    FSock.SSLDoConnect;
    FSock.SSL.SNIHost := '';

    if FSock.LastError <> 0 then
      raise Exception.CreateFmt('http2send: SSLDoConnect error (got ''%d'') - ', [FSock.LastError]);

    // Verify the server agreed to h2 in the ALPN extension.
    negotiatedProto := SSL3GetNegotiatedALPN(FSock.SSL);
    if negotiatedProto <> 'h2' then
      raise Exception.CreateFmt(
        'http2send: server did not negotiate h2 via ALPN (got ''%s'') - '
        + 'server may not support HTTP/2', [negotiatedProto]);

    // 1. client connection preface
    FSock.SendString(H2_PREFACE);

    // 2. empty SETTINGS frame (accept server defaults)
    WriteFrame(FT_SETTINGS, 0, 0, '');

    // 3. send our HEADERS frame for the single request stream (id=1)
    headerBlock := HpackEncodeRequestHeaders(Method, host, path, 'https');
    WriteFrame(FT_HEADERS, FLAG_END_HEADERS or FLAG_END_STREAM, 1, headerBlock);

    // 4. read frames until we've seen the server's SETTINGS ack flow and
    //    our stream's response headers + body (END_STREAM).
    gotEndStream     := False;
    pendingHdrBlock  := '';
    pendingEndStream := False;
    decoded := TStringList.Create;
    try
      while not gotEndStream do
      begin
        if not ReadFrame(frame) then
          Break;
        case frame.FType of
          FT_SETTINGS:
            if (frame.Flags and FLAG_ACK) = 0 then
              WriteFrame(FT_SETTINGS, FLAG_ACK, 0, ''); // ack server settings

          FT_PING:
            if (frame.Flags and FLAG_ACK) = 0 then
              WriteFrame(FT_PING, FLAG_ACK, 0, frame.Payload);

          FT_HEADERS:
            if frame.StreamID = 1 then
            begin
              // RFC 7540 s6.2: a HEADERS frame may be followed by zero or
              // more CONTINUATION frames before END_HEADERS.  Accumulate.
              pendingHdrBlock  := frame.Payload;
              pendingEndStream := (frame.Flags and FLAG_END_STREAM) <> 0;
              if (frame.Flags and FLAG_END_HEADERS) <> 0 then
              begin
                decoded.Clear;
                HpackDecodeInto(pendingHdrBlock, decoded);
                for j := 0 to decoded.Count - 1 do
                  FHeaders.Add(decoded[j]);
                pendingHdrBlock := '';
                if pendingEndStream then
                  gotEndStream := True;
              end;
            end;

          FT_CONTINUATION:
            // RFC 7540 s6.10: append and decode when END_HEADERS arrives.
            if frame.StreamID = 1 then
            begin
              pendingHdrBlock := pendingHdrBlock + frame.Payload;
              if (frame.Flags and FLAG_END_HEADERS) <> 0 then
              begin
                decoded.Clear;
                HpackDecodeInto(pendingHdrBlock, decoded);
                for j := 0 to decoded.Count - 1 do
                  FHeaders.Add(decoded[j]);
                pendingHdrBlock := '';
                if pendingEndStream then
                  gotEndStream := True;
              end;
            end;

          FT_DATA:
            if frame.StreamID = 1 then
            begin
              if frame.Payload <> '' then
              begin
                FDocument.WriteBuffer(frame.Payload[1], Length(frame.Payload));
                // RFC 7540 s6.9: return the consumed bytes as a WINDOW_UPDATE
                // so the server's flow-control window doesn't stall on large
                // responses (initial window is only 65535 bytes).
                windowIncrement := Length(frame.Payload);
                wuPayload :=
                  AnsiChar((windowIncrement shr 24) and $7F) +
                  AnsiChar((windowIncrement shr 16) and $FF) +
                  AnsiChar((windowIncrement shr  8) and $FF) +
                  AnsiChar( windowIncrement         and $FF);
                WriteFrame(FT_WINDOW_UPDATE, 0, 1, wuPayload); // stream
                WriteFrame(FT_WINDOW_UPDATE, 0, 0, wuPayload); // connection
              end;
              if (frame.Flags and FLAG_END_STREAM) <> 0 then
                gotEndStream := True;
            end;

          FT_GOAWAY:
            gotEndStream := True;
          // RST_STREAM, PRIORITY, PUSH_PROMISE: read and discard.
        end;
      end;
    finally
      decoded.Free;
    end;

    // pull :status out of whatever we decoded (best-effort, see HPACK note)
    for j := 0 to FHeaders.Count - 1 do
      if Pos(':status', FHeaders[j]) = 1 then
      begin
        statusLine := Trim(Copy(FHeaders[j], Pos(':', FHeaders[j], 2) + 1, MaxInt));
        FResultCode := StrToIntDef(statusLine, 0);
        Break;
      end;

    FDocument.Position := 0;
    Result := True;
  finally
    FSock.Free;
  end;
end;

end.
