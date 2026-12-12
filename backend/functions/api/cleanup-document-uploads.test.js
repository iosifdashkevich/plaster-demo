import test from "node:test";
import assert from "node:assert/strict";
import { parseCleanupInteger, assertCleanupBucketVersioningDisabled, createCleanupStorageAdapter } from "./cleanup-document-uploads.js";

test("cleanup refuses to delete objects until bucket versioning is explicitly confirmed disabled",()=>{
  assert.throws(()=>assertCleanupBucketVersioningDisabled({}),/DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.throws(()=>assertCleanupBucketVersioningDisabled({DOCUMENT_STORAGE_VERSIONING_MODE:"enabled"}),/DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.throws(()=>assertCleanupBucketVersioningDisabled({DOCUMENT_STORAGE_VERSIONING_MODE:"unknown"}),/DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED/);
  assert.doesNotThrow(()=>assertCleanupBucketVersioningDisabled({DOCUMENT_STORAGE_VERSIONING_MODE:"disabled"}));
});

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


test("cleanup selects the configured storage provider used by the API runtime",()=>{
  const selectel={name:"selectel"};
  const yandex={name:"yandex"};
  const createSelectel=({env})=>({provider:"selectel",env});
  const createYandex=({env})=>({provider:"yandex",env});
  assert.equal(createCleanupStorageAdapter({env:{DOCUMENT_STORAGE_PROVIDER:"selectel_s3"},createSelectel,createYandex}).provider,"selectel");
  assert.equal(createCleanupStorageAdapter({env:{DOCUMENT_STORAGE_PROVIDER:"yandex_s3"},createSelectel,createYandex}).provider,"yandex");
  assert.equal(createCleanupStorageAdapter({env:{},createSelectel,createYandex}).provider,"selectel");
  assert.throws(()=>createCleanupStorageAdapter({env:{DOCUMENT_STORAGE_PROVIDER:"unknown"},createSelectel,createYandex}),/DOCUMENT_STORAGE_PROVIDER_UNSUPPORTED/);
});
