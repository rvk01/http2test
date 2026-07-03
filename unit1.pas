unit Unit1;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Forms, Controls, Graphics, Dialogs, StdCtrls;

type

  { TForm1 }

  TForm1 = class(TForm)
    btHTTP2: TButton;
    btHTTP11: TButton;
    Memo1: TMemo;
    procedure btHTTP2Click(Sender: TObject);
    procedure btHTTP11Click(Sender: TObject);
  private

  public

  end;

var
  Form1: TForm1;

implementation
uses http2send, httpsend;

{$R *.lfm}

{ TForm1 }

// put the _ssl_openssl3.pas and _ssl_openssl3_lib.pas over the
// original ssl_openssl3.pas and ssl_openssl3_lib.pas

procedure TForm1.btHTTP2Click(Sender: TObject);
var
  h: THTTP2Send;
  Response: string;
begin
  h := THTTP2Send.Create;
  try
    Memo1.Clear;
    if h.HTTPMethod('GET', 'https://nghttp2.org') then
    begin
      SetLength(Response, h.Document.Size);
      h.Document.Position := 0;
      h.Document.ReadBuffer(Pointer(Response)^, Length(Response));
      Memo1.Lines.Add(h.Headers.Text);
      Memo1.Lines.Add(Response);
      Memo1.CaretPos := Point(0, 0);
      Memo1.SelStart := 0;
    end
    else
      Memo1.Lines.Add('ERROR');
  finally
    h.Free;
  end;
end;

procedure TForm1.btHTTP11Click(Sender: TObject);
var
  h: THTTPSend;
  Response: string;
begin
  h := THTTPSend.Create;
  try
    Memo1.Clear;
    if h.HTTPMethod('GET', 'https://nghttp2.org') then
    begin
      SetLength(Response, h.Document.Size);
      h.Document.Position := 0;
      h.Document.ReadBuffer(Pointer(Response)^, Length(Response));
      Memo1.Lines.Add(h.Headers.Text);
      Memo1.Lines.Add(Response);
      Memo1.CaretPos := Point(0, 0);
      Memo1.SelStart := 0;
    end
    else
      Memo1.Lines.Add('ERROR');
  finally
    h.Free;
  end;
end;

end.

