import test from "node:test";
import assert from "node:assert/strict";
import { cleanupExpiredDocumentUploads } from "./document-upload-cleanup.js";

const item = {documentId:"11111111-1111-4111-8111-111111111111",
  versionId:"22222222-2222-4222-8222-222222222222",
  objectKey:"quarantine/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222"};

function fixture(overrides={}) {
  const calls={deleted:[],marked:[],fresh:0};
  const repository={
    listExpiredDocumentUploadIntents:async()=>[item],
    getExpiredDocumentUploadCleanupIntent:async()=>{calls.fresh++;return item;},
    markDocumentUploadExpired:async value=>{calls.marked.push(value);return {expired:true};},
    withDocumentPublicationLock:async(_key,operation)=>({locked:true,result:await operation()}),
    ...overrides
  };
  const storage={enabled:true,deleteObject:async value=>calls.deleted.push(value)};
  return {repository,storage,calls};
}

test("cleanup rechecks expiry under the version lock before deleting quarantine object",async()=>{
  const {repository,storage,calls}=fixture();
  const result=await cleanupExpiredDocumentUploads({repository,storage,now:()=>new Date("2026-12-11T12:00:00.000Z")});
  assert.deepEqual(result,{candidates:1,deleted:1,skipped:0,failed:0,errors:[]});
  assert.equal(calls.fresh,1);
  assert.deepEqual(calls.deleted,[{objectKey:item.objectKey,privileged:true}]);
  assert.equal(calls.marked[0].documentId,item.documentId);
  assert.equal(calls.marked[0].versionId,item.versionId);
});

test("cleanup skips a candidate that is no longer pending or has not passed grace",async()=>{
  const {repository,storage,calls}=fixture({getExpiredDocumentUploadCleanupIntent:async()=>null});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.skipped,1);
  assert.equal(calls.deleted.length,0);
  assert.equal(calls.marked.length,0);
});

test("cleanup never deletes when the per-version lock is busy",async()=>{
  const {repository,storage,calls}=fixture({withDocumentPublicationLock:async()=>({locked:false})});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.skipped,1);
  assert.equal(calls.deleted.length,0);
});

test("cleanup rejects non-quarantine object keys",async()=>{
  const {repository,storage,calls}=fixture({getExpiredDocumentUploadCleanupIntent:async()=>({...item,objectKey:"documents/a/b"})});
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(calls.deleted.length,0);
  assert.equal(calls.marked.length,0);
});

test("cleanup records failure and can safely retry after an object deletion error",async()=>{
  const {repository,storage,calls}=fixture();
  storage.deleteObject=async()=>{const error=new Error("private bucket details must not be logged");error.code="STORAGE_TEMPORARY_FAILURE";throw error;};
  const result=await cleanupExpiredDocumentUploads({repository,storage});
  assert.equal(result.failed,1);
  assert.equal(result.errors[0].code,"STORAGE_TEMPORARY_FAILURE");
  assert.equal(calls.marked.length,0);
});
