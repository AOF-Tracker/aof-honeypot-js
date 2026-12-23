import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { classify, scan, canary } from "../worker/evidence.js";

test("attack classes match the Go collector", () => {
  for (const {input,headers,want} of JSON.parse(readFileSync("tests/techniques.json")))
    assert.deepEqual(classify(input,headers),want,input);
});

test("hostile input stays cheap", () => {
  const fill = piece => piece.repeat(Math.ceil(8192/piece.length)).slice(0,8192);
  for (const piece of ["<svg ","<svg on","..\\","../a","{{","${","'","' ","union  ","sleep (","<!doctype ","eyJaaaaaaaa.","a","0","%25","on","()  "]) {
    const start = performance.now();
    classify(fill(piece),fill(piece));
    scan(fill(piece));
    assert(performance.now()-start < 100, piece);
  }
});

test("tokens issued by the host site are dropped", () => {
  const foreign = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh";
  assert.deepEqual(scan("Bearer "+foreign),{tokens:[],records:[]});
  const id = "ab".repeat(20), mine = canary(id,1800000000);
  assert.deepEqual(scan("Bearer "+mine).tokens,[{id,expires:1800000000,intact:true}]);
});
