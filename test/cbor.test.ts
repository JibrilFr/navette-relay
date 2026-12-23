import { describe, expect, it } from "vitest";
import { DecodeError, decode, encode, type Value } from "../src/cbor";

const unhex = (text: string) => Uint8Array.from(text.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));

describe("CBOR", () => {
  // RFC 8949, appendix A.
  const examples: [string, Value][] = [
    ["00", 0],
    ["17", 23],
    ["1818", 24],
    ["1903e8", 1000],
    ["1a000f4240", 1_000_000],
    ["1b000000e8d4a51000", 1_000_000_000_000],
    ["f4", false],
    ["f5", true],
    ["f6", null],
    ["4401020304", Uint8Array.of(1, 2, 3, 4)],
    ["62c3bc", "ü"],
    ["8301820203820405", [1, [2, 3], [4, 5]]],
    [
      "a201020304",
      new Map([
        [1, 2],
        [3, 4],
      ]),
    ],
  ];
  it.each(examples)("reads and writes %s", (bytes, value) => {
    expect(decode(unhex(bytes))).toEqual(value);
    expect(encode(value)).toEqual(unhex(bytes));
  });

  it.each([
    ["not the shortest form", ["1817", "190018", "1a0000ffff", "1b00000000ffffffff", "5800"]],
    ["numbers that JavaScript cannot hold", ["1b0020000000000000", "1bffffffffffffffff"]],
    ["other types", ["20", "c000", "f7", "f93c00", "fb3ff199999999999a", "f820", "5f4100ff", "9fff", "1c"]],
    ["wrong maps", ["a201020102", "a203040102", "a1616101", "a101"]],
    ["wrong lengths", ["", "42", "4201", "9affffffff", "baffffffff", "0000"]],
    ["wrong text", ["61ff", "62c328"]],
    ["deep nesting", [`${"81".repeat(12)}00`]],
  ])("refuses %s", (_, inputs) => {
    for (const input of inputs) expect(() => decode(unhex(input)), input).toThrow(DecodeError);
  });
});
