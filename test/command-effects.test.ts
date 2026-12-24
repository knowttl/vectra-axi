import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { catalogue, inventory } from "../src/catalogue.js";
import { commandEffect, commandEffectsDocument } from "../src/docs.js";

it("keeps the published command-effects.json current", () => {
  expect(readFileSync(new URL("../command-effects.json", import.meta.url), "utf8").replace(/\r\n/g, "\n"))
    .toBe(commandEffectsDocument());
});

it.each(Object.keys(catalogue))("never labels %s a read when it sends a non-GET operation", (leaf) => {
  const sends = inventory.operations.filter((operation) => operation.command === (leaf.startsWith("group member ") && leaf !== "group member list" ? "group member set" : leaf));
  if (sends.some((operation) => operation.method !== "GET" || operation.effect !== "read")) {
    expect(commandEffect(leaf)).toBe("write");
  }
});

it.each([
  ["setting syslog set", "write"],
  ["setting kafka set", "write"],
  ["group member add", "write"],
  ["api post", "write"],
  ["api get", "read"],
  ["detection list", "read"],
  ["setup hooks", "local"],
])("labels %s as %s", (leaf, effect) => {
  expect(commandEffect(leaf)).toBe(effect);
});

it.each(inventory.operations.filter((operation) => operation.command !== null && operation.effect === "read"))
("never files the read $id under a write command", (operation) => {
  expect(commandEffect(operation.command!)).toBe("read");
});

it("labels a command with no inventory operation and no listed effect as a write", () => {
  expect(commandEffect("future unknown leaf")).toBe("write");
});
