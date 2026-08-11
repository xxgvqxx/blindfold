import { describe, expect, test } from "bun:test";
import { LineReader } from "../src/shared/rpc";

/**
 * Every RPC message on both ends of the socket is reassembled here, so
 * arbitrary chunk boundaries must not lose or split a message.
 */

function collect(chunks: (string | Buffer)[]): string[] {
  const lines: string[] = [];
  const reader = new LineReader((l) => lines.push(l));
  for (const c of chunks) reader.push(c);
  return lines;
}

describe("LineReader", () => {
  test("whole lines in one chunk", () => {
    expect(collect(['{"a":1}\n{"b":2}\n'])).toEqual(['{"a":1}', '{"b":2}']);
  });

  test("a message split across chunks is reassembled", () => {
    expect(collect(['{"a":', "1}", "\n"])).toEqual(['{"a":1}']);
  });

  test("a chunk boundary landing exactly on the newline", () => {
    expect(collect(['{"a":1}', "\n", '{"b":2}\n'])).toEqual(['{"a":1}', '{"b":2}']);
  });

  test("several messages arriving in one chunk with a partial tail", () => {
    const lines = collect(['{"a":1}\n{"b":2}\n{"c":']);
    expect(lines).toEqual(['{"a":1}', '{"b":2}']);
  });

  test("an incomplete message emits nothing until its newline arrives", () => {
    const lines: string[] = [];
    const reader = new LineReader((l) => lines.push(l));
    reader.push('{"partial":true}');
    expect(lines).toEqual([]);
    reader.push("\n");
    expect(lines).toEqual(['{"partial":true}']);
  });

  test("blank lines and keepalive newlines are ignored", () => {
    expect(collect(["\n\n", '{"a":1}\n', "  \n"])).toEqual(['{"a":1}']);
  });

  test("Buffer chunks work, including a multi-byte character split in two", () => {
    const payload = Buffer.from('{"s":"café"}\n', "utf8");
    // Split mid-é (2 bytes in UTF-8) to prove chunk boundaries are byte-safe.
    const cut = payload.indexOf(Buffer.from("é", "utf8")) + 1;
    const lines = collect([payload.subarray(0, cut), payload.subarray(cut)]);
    expect(lines).toEqual(['{"s":"café"}']);
  });
});
