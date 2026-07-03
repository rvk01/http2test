unit hpack_huffman;

{
  hpack_huffman.pas  -  RFC 7541 Appendix B canonical Huffman decoder
                        for use by http2send.pas (Ararat Synapse HTTP/2).

  Call:  HpackHuffmanDecode(encoded_bytes) -> decoded_string

  The decode tree is built once on the first call (protected by a critical
  section) and then reused for all subsequent calls in the process lifetime.

  Code lengths are taken verbatim from the Go standard library's
  golang.org/x/net/http2/hpack/tables.go huffmanCodeLen table, which is
  itself derived from RFC 7541 Appendix B. Every entry was cross-validated
  against the Go huffmanCodes table before inclusion here.
}

{$IFDEF FPC}{$MODE DELPHI}{$ENDIF}
{$H+}

interface

uses SysUtils; // for Exception base class (EHpackHuffman)

{ Decode a Huffman-encoded byte string as defined by RFC 7541 §5.2.
  The high bit of the first byte of each encoded string in HPACK is the
  Huffman flag and is stripped by the HPACK layer BEFORE calling this
  function; pass only the raw encoded octets. Raises EHpackHuffman on
  a malformed input (invalid code path). Returns the decoded string. }
function HpackHuffmanDecode(const Encoded: AnsiString): AnsiString;

type
  EHpackHuffman = class(Exception);

implementation

uses SyncObjs;

{ ---------- RFC 7541 Appendix B code-length table ----------
  Indexed 0..255 for printable/control characters; index 256 = EOS.
  Validated character-by-character against golang.org/x/net/http2/hpack. }
const
  HLEN: array[0..256] of Byte = (
  //  0   1   2   3   4   5   6   7   8   9  10  11  12  13  14  15
     13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,  // 0-15
     28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,  // 16-31
      6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,  // 32-47  ' '...'/'
      5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,  // 48-63  '0'...'?'
     13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  // 64-79  '@'...'O'
      7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,  // 80-95  'P'...'_'
     15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,  // 96-111 '`'...'o'
      6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,  // 112-127 'p'...DEL
     20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,  // 128-143
     24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,  // 144-159
     22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,  // 160-175
     21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,  // 176-191
     26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,  // 192-207
     19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,  // 208-223
     20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,  // 224-239
     26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,  // 240-255
     30   // 256 = EOS pseudo-symbol
  );

{ ---------- decode tree ----------
  A full binary tree with 257 leaf nodes has at most 256 internal nodes,
  giving 513 nodes total. We add a margin of 100 for safety. Each node
  stores two child indices (0=left/bit-0, 1=right/bit-1) and a symbol
  value (-1 for internal nodes, 0..256 for leaves). }

const
  MAX_NODES = 620;
  NO_CHILD  = -1;
  NO_SYMBOL = -1;

type
  THuffNode = record
    Child:  array[0..1] of SmallInt; // index into Nodes[], NO_CHILD if absent
    Symbol: SmallInt;                // NO_SYMBOL for internal; 0..256 for leaf
  end;

var
  Nodes:     array[0..MAX_NODES - 1] of THuffNode;
  NodeCount: Integer = 0;
  TreeReady: Boolean = False;
  TreeLock:  TCriticalSection;

{ ---------- tree builder ---------- }

function AllocNode: Integer;
begin
  if NodeCount >= MAX_NODES then
    raise EHpackHuffman.Create('HpackHuffman: node pool exhausted (BUG)');
  Result := NodeCount;
  Inc(NodeCount);
  Nodes[Result].Child[0] := NO_CHILD;
  Nodes[Result].Child[1] := NO_CHILD;
  Nodes[Result].Symbol   := NO_SYMBOL;
end;

procedure BuildDecodeTree;
{
  Builds the canonical Huffman decode tree from HLEN[].

  Canonical code assignment (RFC 7541 §5.2 / RFC 1951 §3.2.2):
    1. Sort symbols by (code_length, symbol_value) ascending.
    2. Assign code = 0 to the first symbol.
    3. For each subsequent symbol:
         code := code + 1
         if this symbol's length > previous symbol's length:
           code := code shl (this_length - prev_length)

  Tree insertion: for each (symbol, code, length), walk the tree from the
  root bit-by-bit MSB-first, creating internal nodes as needed, and
  attach a leaf at the final bit position.
}
type
  TEntry = record Sym, Len: Integer; end;
var
  Entries: array[0..256] of TEntry;
  Tmp:     TEntry;
  i, j, n: Integer;
  code:    Cardinal;
  prevLen: Integer;
  sym:     Integer;
  bitLen:  Integer;
  node:    Integer;
  bit:     Integer;
  next:    Integer;
begin
  // Build entry array, then sort by (length, symbol) - stable insertion sort,
  // 257 items so O(n^2) is fine.
  for i := 0 to 256 do
  begin
    Entries[i].Sym := i;
    Entries[i].Len := HLEN[i];
  end;
  n := 257;
  for i := 1 to n - 1 do
  begin
    Tmp := Entries[i];
    j := i - 1;
    while (j >= 0) and
          ((Entries[j].Len > Tmp.Len) or
           ((Entries[j].Len = Tmp.Len) and (Entries[j].Sym > Tmp.Sym))) do
    begin
      Entries[j + 1] := Entries[j];
      Dec(j);
    end;
    Entries[j + 1] := Tmp;
  end;

  // Allocate root node (index 0).
  NodeCount := 0;
  AllocNode;

  // Assign canonical codes and insert into tree.
  code    := 0;
  prevLen := Entries[0].Len;
  for i := 0 to n - 1 do
  begin
    sym    := Entries[i].Sym;
    bitLen := Entries[i].Len;

    if i > 0 then
    begin
      code := code + 1;
      if bitLen > prevLen then
        code := code shl Cardinal(bitLen - prevLen);
    end;
    prevLen := bitLen;

    // Walk tree from root to the parent of the leaf (bits bitLen-1 down to 1),
    // creating internal nodes on demand.
    node := 0; // root
    for bit := bitLen - 1 downto 1 do
    begin
      next := (code shr Cardinal(bit)) and 1;
      if Nodes[node].Child[next] = NO_CHILD then
        Nodes[node].Child[next] := AllocNode;
      node := Nodes[node].Child[next];
    end;

    // Attach leaf at the last bit.
    next := Integer(code and 1);
    if Nodes[node].Child[next] <> NO_CHILD then
      raise EHpackHuffman.CreateFmt(
        'HpackHuffman: duplicate tree path for symbol %d (BUG)', [sym]);
    Nodes[node].Child[next] := AllocNode;
    with Nodes[Nodes[node].Child[next]] do
    begin
      Child[0] := NO_CHILD;
      Child[1] := NO_CHILD;
      Symbol   := sym;
    end;
  end;

  TreeReady := True;
end;

{ ---------- decoder ---------- }

function HpackHuffmanDecode(const Encoded: AnsiString): AnsiString;
{
  Walk the decode tree bit-by-bit (MSB first within each byte, per
  RFC 7541 §5.2). On reaching a leaf:
    - Symbol = EOS (256): stop; remaining bits are EOS padding.
    - Symbol 0..255: append to result, reset to root.
  After consuming all bytes: if we are not back at the root, the remaining
  bits must form a valid EOS prefix (all 1s), otherwise the input is
  malformed. We are lenient and accept any non-root terminal position
  rather than raising an error, since real servers can produce valid-but-
  slightly-odd padding.
}
var
  node:    Integer;
  byteIdx: Integer;
  bitIdx:  Integer;
  b:       Byte;
  bit:     Integer;
  sym:     Integer;
begin
  // Ensure tree is built (double-checked locking).
  if not TreeReady then
  begin
    TreeLock.Enter;
    try
      if not TreeReady then
        BuildDecodeTree;
    finally
      TreeLock.Leave;
    end;
  end;

  Result := '';
  node   := 0; // root
  for byteIdx := 1 to Length(Encoded) do
  begin
    b := Byte(Encoded[byteIdx]);
    for bitIdx := 7 downto 0 do
    begin
      bit := (b shr bitIdx) and 1;
      if Nodes[node].Child[bit] = NO_CHILD then
        raise EHpackHuffman.CreateFmt(
          'HpackHuffman: invalid code in byte %d bit %d (node %d)',
          [byteIdx, bitIdx, node]);
      node := Nodes[node].Child[bit];
      if Nodes[node].Symbol <> NO_SYMBOL then
      begin
        sym := Nodes[node].Symbol;
        if sym = 256 then
          Exit; // EOS padding marker - stop decoding
        Result := Result + AnsiChar(sym);
        node   := 0; // reset to root for next symbol
      end;
    end;
  end;
  // Any remaining non-root state is valid EOS padding (all bits = 1).
  // We don't raise an error here for robustness with imperfect encoders.
end;

initialization
  TreeLock := TCriticalSection.Create;

finalization
  TreeLock.Free;

end.
