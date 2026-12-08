import { describe, expect, it } from "vitest";
import { hostFromUserInput } from "./host-input";

describe("hostname field input", () => {
  it("keeps plain hostnames unchanged apart from whitespace", () => {
    expect(hostFromUserInput("  example.com ")).toBe("example.com");
    expect(hostFromUserInput("bad input")).toBe("bad input");
  });

  it("extracts the hostname from pasted URLs and host:port values", () => {
    expect(hostFromUserInput("https://www.example.com/path?q=1#top")).toBe("www.example.com");
    expect(hostFromUserInput("HTTP://Example.COM")).toBe("example.com");
    expect(hostFromUserInput("example.com:443")).toBe("example.com");
    expect(hostFromUserInput("example.com/login")).toBe("example.com");
    expect(hostFromUserInput("https://user:secret@example.com/")).toBe("example.com");
  });

  it("leaves IP literals for the server policy to reject", () => {
    expect(hostFromUserInput("https://127.0.0.1/")).toBe("127.0.0.1");
    expect(hostFromUserInput("http://[::1]/")).toBe("[::1]");
  });
});
