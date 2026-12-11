import test from "node:test";
import assert from "node:assert/strict";
import { parseCleanupInteger } from "./cleanup-document-uploads.js";

test("cleanup job integer settings accept bounded decimal integers",()=>{
  assert.equal(parseCleanupInteger("25",100,1,500,"INVALID"),25);
  assert.equal(parseCleanupInteger("1440",15,1,1440,"INVALID"),1440);
  assert.equal(parseCleanupInteger(undefined,100,1,500,"INVALID"),100);
});

test("cleanup job integer settings reject coercion, fractions and out-of-range values",()=>{
  for(const value of ["1e2","1.5","-1"," 10","10x","0","501",""]) {
    if(value==="") assert.equal(parseCleanupInteger(value,100,1,500,"INVALID"),100);
    else assert.throws(()=>parseCleanupInteger(value,100,1,500,"INVALID"),/INVALID/);
  }
  assert.throws(()=>parseCleanupInteger("1441",15,1,1440,"INVALID"),/INVALID/);
});
