import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
const sourceBytesFixture=Buffer.concat([Buffer.from("%PDF-1.7"),Buffer.alloc(1016,0x41)]);
const scannedSha256=createHash("sha256").update(sourceBytesFixture).digest("hex");
import {createDisabledDocumentStorageAdapter,createS3CompatibleDocumentStorageAdapter} from "./storage-adapter.js";
const documentId="11111111-1111-4111-8111-111111111111",versionId="22222222-2222-4222-8222-222222222222",objectKey=`documents/${documentId}/${versionId}`;
function makeAdapter({destinationLength=1024,destinationType="application/pdf",destinationChecksum="checksum",sourceType="application/pdf",sourceChecksum="checksum",sourceBytes=sourceBytesFixture,destinationBytes=sourceBytes,copyError=null,deleteError=null,destinationExists=false}={}) {
 const calls=[]; let copied=destinationExists;
 class PutObjectCommand{constructor(input){this.input=input;}} class HeadObjectCommand{constructor(input){this.input=input;}} class GetObjectCommand{constructor(input){this.input=input;}} class DeleteObjectCommand{constructor(input){this.input=input;}} class CopyObjectCommand{constructor(input){this.input=input;}}
 const bodyFor=value=>({async *[Symbol.asyncIterator](){yield Buffer.from(value);}}); const client={send:async command=>{calls.push(command);if(command instanceof HeadObjectCommand){if(command.input.Key.startsWith("quarantine/"))return {ContentLength:Buffer.byteLength(sourceBytes),ContentType:sourceType,ChecksumSHA256:sourceChecksum};if(!copied){const error=new Error("NotFound");error.name="NotFound";error.$metadata={httpStatusCode:404};throw error;}return {ContentLength:destinationLength,ContentType:destinationType,ChecksumSHA256:destinationChecksum};}if(command instanceof GetObjectCommand)return {Body:bodyFor(command.input.Key.startsWith("documents/")?destinationBytes:sourceBytes)};if(command instanceof CopyObjectCommand&&copyError)throw copyError;if(command instanceof CopyObjectCommand)copied=true;if(command instanceof DeleteObjectCommand&&deleteError)throw deleteError;return {}; }};
 const adapter=createS3CompatibleDocumentStorageAdapter({client,bucket:"obektika-private-test",commands:{PutObjectCommand,HeadObjectCommand,GetObjectCommand,DeleteObjectCommand,CopyObjectCommand},presignPutObject:async(_c,command,options)=>{calls.push({type:"put-presign",command,options});return "https://storage.example/upload";},presignGetObject:async(_c,command,options)=>{calls.push({type:"get-presign",command,options});return "https://storage.example/download";},clock:()=>new Date("2026-12-11T12:00:00.000Z"),enabled:true});
 return {adapter,calls,classes:{PutObjectCommand,HeadObjectCommand,GetObjectCommand,DeleteObjectCommand,CopyObjectCommand}};
}
test("storage is disabled by default and fails closed",async()=>{const a=createDisabledDocumentStorageAdapter();assert.equal(a.enabled,false);await assert.rejects(a.createQuarantineUpload({}),/STORAGE_NOT_CONFIGURED/);await assert.rejects(a.createPrivateDownloadUrl({}),/STORAGE_NOT_CONFIGURED/);});
test("S3 adapter refuses incomplete dependencies",()=>{assert.throws(()=>createS3CompatibleDocumentStorageAdapter({enabled:true}),/STORAGE_ADAPTER_DEPENDENCIES_REQUIRED/);});
test("upload requires authorization, UUID identities, allowed MIME and bounded size",async()=>{const {adapter,calls}=makeAdapter();await assert.rejects(adapter.createQuarantineUpload({documentId,versionId,contentType:"application/pdf",contentLength:100,authorized:false}),/STORAGE_UPLOAD_FORBIDDEN/);await assert.rejects(adapter.createQuarantineUpload({documentId:"../public",versionId,contentType:"application/pdf",contentLength:100,authorized:true}),/STORAGE_OBJECT_ID_INVALID/);await assert.rejects(adapter.createQuarantineUpload({documentId,versionId,contentType:"text/html",contentLength:100,authorized:true}),/STORAGE_CONTENT_TYPE_UNSUPPORTED/);await assert.rejects(adapter.createQuarantineUpload({documentId,versionId,contentType:"application/pdf",contentLength:16*1024*1024,authorized:true}),/STORAGE_CONTENT_LENGTH_INVALID/);assert.equal(calls.length,0);});
test("upload creates opaque quarantine keys and short-lived HTTPS targets",async()=>{const {adapter,calls,classes}=makeAdapter();const r=await adapter.createQuarantineUpload({documentId,versionId,contentType:"application/pdf",contentLength:1024,authorized:true});assert.equal(r.objectKey,`quarantine/${documentId}/${versionId}`);assert.equal(r.uploadUrl,"https://storage.example/upload");assert.equal(r.expiresAt,"2026-12-11T12:02:00.000Z");assert.deepEqual(r.requiredHeaders,{"content-type":"application/pdf","if-none-match":"*"});assert.equal(Object.hasOwn(r.requiredHeaders,"content-length"),false);assert.ok(calls[0].command instanceof classes.PutObjectCommand);assert.equal(calls[0].command.input.IfNoneMatch,"*");assert.equal(calls[0].command.input.ServerSideEncryption,"AES256");assert.equal(calls[0].options.expiresIn,120);});
test("upload TTL cannot exceed five minutes",async()=>{const {adapter}=makeAdapter();await assert.rejects(adapter.createQuarantineUpload({documentId,versionId,contentType:"application/pdf",contentLength:1024,authorized:true,expiresInSeconds:301}),/STORAGE_TTL_OUT_OF_RANGE/);});
test("server-side hashing verifies actual file signatures instead of trusting browser MIME metadata",async()=>{
 const {adapter}=makeAdapter({sourceBytes:Buffer.alloc(1024,0x41)});
 await assert.rejects(adapter.hashQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:1024,authorized:true}),/STORAGE_FILE_SIGNATURE_UNSUPPORTED/);
 const {adapter:pngAdapter}=makeAdapter({sourceType:"image/png",sourceBytes:Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),Buffer.alloc(1016,0x41)])});
 const png=await pngAdapter.hashQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:1024,authorized:true});
 assert.equal(png.contentType,"image/png");
 const {adapter:mismatchAdapter}=makeAdapter({sourceType:"application/pdf",sourceBytes:Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),Buffer.alloc(1016,0x41)])});
 await assert.rejects(mismatchAdapter.hashQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:1024,authorized:true}),/STORAGE_CONTENT_TYPE_MISMATCH/);
});

test("head inspection checks actual length and returns safe scan inputs",async()=>{const {adapter}=makeAdapter();const r=await adapter.inspectQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:1024});assert.deepEqual(r,{contentLength:1024,contentType:"application/pdf",checksumSha256:"checksum"});await assert.rejects(adapter.inspectQuarantineObject({objectKey:"quarantine/../../public"}),/STORAGE_OBJECT_KEY_INVALID/);await assert.rejects(adapter.inspectQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:999}),/STORAGE_OBJECT_LENGTH_MISMATCH/);});
test("promotion requires a clean approved version and matching private object identities",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 const sourceObjectKey=`quarantine/${documentId}/${versionId}`;
 await assert.rejects(adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:objectKey,authorized:false,scanStatus:"clean",reviewStatus:"approved"}),/STORAGE_PROMOTION_FORBIDDEN/);
 await assert.rejects(adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:objectKey,authorized:true,scanStatus:"pending",reviewStatus:"approved"}),/STORAGE_DOCUMENT_NOT_RELEASED/);
 await assert.rejects(adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:objectKey,authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024}),/STORAGE_SCAN_DIGEST_REQUIRED/);
 await assert.rejects(adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:`documents/${documentId}/33333333-3333-4333-8333-333333333333`,authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedSha256Hex:scannedSha256}),/STORAGE_OBJECT_ID_MISMATCH/);
 assert.equal(calls.length,0);
 const result=await adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:objectKey,authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256});
 assert.deepEqual(result,{objectKey,sourceObjectKey,contentLength:1024,sourceRetained:true});
 assert.ok(calls[0] instanceof classes.HeadObjectCommand);
 assert.ok(calls[1] instanceof classes.GetObjectCommand);
 assert.ok(calls[2] instanceof classes.HeadObjectCommand);
 assert.ok(calls[3] instanceof classes.CopyObjectCommand);
 assert.equal(calls[2].input.Key,objectKey);
 assert.equal(calls[3].input.ServerSideEncryption,"AES256");
 assert.ok(calls[4] instanceof classes.HeadObjectCommand);
 assert.ok(calls[5] instanceof classes.GetObjectCommand);
 assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
});
test("promotion refuses a quarantine object whose bytes differ from the malware-scanned digest",async()=>{
 const {adapter,calls,classes}=makeAdapter({sourceBytes:Buffer.concat([Buffer.from("%PDF-1.7"),Buffer.alloc(1016,0x42)])});
 await assert.rejects(adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 }),/STORAGE_SCAN_DIGEST_MISMATCH/);
 assert.equal(calls.some(command=>command instanceof classes.CopyObjectCommand),false);
});
test("promotion verifies destination bytes against the scanned digest after copy",async()=>{
 const {adapter,calls,classes}=makeAdapter({destinationBytes:Buffer.concat([Buffer.from("%PDF-1.7"),Buffer.alloc(1016,0x42)])});
 await assert.rejects(adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 }),/STORAGE_PROMOTION_VERIFICATION_FAILED/);
 assert.equal(calls.some(command=>command instanceof classes.CopyObjectCommand),true);
 assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
});
test("promotion retry reuses an existing exact private destination without overwriting it",async()=>{
 const {adapter,calls,classes}=makeAdapter({destinationExists:true});
 const result=await adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 });
 assert.equal(result.alreadyPromoted,true);
 assert.equal(result.sourceRetained,true);
 assert.equal(calls.filter(command=>command instanceof classes.HeadObjectCommand).length,2);
 assert.equal(calls.some(command=>command instanceof classes.CopyObjectCommand),false);
});
test("promotion refuses to overwrite an existing destination with different bytes",async()=>{
 const {adapter,calls,classes}=makeAdapter({destinationExists:true,destinationChecksum:"different"});
 await assert.rejects(adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 }),/STORAGE_PROMOTION_VERIFICATION_FAILED/);
 assert.equal(calls.some(command=>command instanceof classes.CopyObjectCommand),false);
});
test("promotion never deletes quarantine source when destination verification fails",async()=>{
 const {adapter,calls,classes}=makeAdapter({destinationLength:2048});
 await assert.rejects(adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 }),/STORAGE_PROMOTION_VERIFICATION_FAILED/);
 assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
});
test("download requires authorization, clean scan, approved review and private prefix",async()=>{const {adapter,calls}=makeAdapter();await assert.rejects(adapter.createPrivateDownloadUrl({objectKey,authorized:false,scanStatus:"clean",reviewStatus:"approved"}),/STORAGE_DOWNLOAD_FORBIDDEN/);await assert.rejects(adapter.createPrivateDownloadUrl({objectKey,authorized:true,scanStatus:"pending",reviewStatus:"approved"}),/STORAGE_DOCUMENT_NOT_RELEASED/);await assert.rejects(adapter.createPrivateDownloadUrl({objectKey,authorized:true,scanStatus:"clean",reviewStatus:"pending_review"}),/STORAGE_DOCUMENT_NOT_RELEASED/);await assert.rejects(adapter.createPrivateDownloadUrl({objectKey:`quarantine/${documentId}/${versionId}`,authorized:true,scanStatus:"clean",reviewStatus:"approved"}),/STORAGE_OBJECT_KEY_INVALID/);assert.equal(calls.length,0);const r=await adapter.createPrivateDownloadUrl({objectKey,authorized:true,scanStatus:"clean",reviewStatus:"approved"});assert.equal(r.downloadUrl,"https://storage.example/download");assert.equal(calls.at(-1).command.input.ResponseContentDisposition,"attachment");assert.equal(r.expiresAt,"2026-12-11T12:01:00.000Z");});
test("delete requires privilege and is restricted to quarantine keys only",async()=>{const {adapter,calls,classes}=makeAdapter();await assert.rejects(adapter.deleteObject({objectKey:`quarantine/${documentId}/${versionId}`,privileged:false}),/STORAGE_DELETE_FORBIDDEN/);await assert.rejects(adapter.deleteObject({objectKey:"public/anything",privileged:true}),/STORAGE_DELETE_SCOPE_FORBIDDEN/);await assert.rejects(adapter.deleteObject({objectKey,privileged:true}),/STORAGE_DELETE_SCOPE_FORBIDDEN/);assert.equal(calls.length,0);assert.deepEqual(await adapter.deleteObject({objectKey:`quarantine/${documentId}/${versionId}`,privileged:true}),{deleted:true});assert.ok(calls[0] instanceof classes.DeleteObjectCommand);});

test("promotion rejects missing or changed destination MIME and checksum metadata",async()=>{
 for (const options of [{destinationType:null},{destinationType:"image/png"},{destinationChecksum:"different"}]) {
  const {adapter,calls,classes}=makeAdapter(options);
  await assert.rejects(adapter.promoteQuarantinedObject({
   sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
   authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
  }),/STORAGE_PROMOTION_VERIFICATION_FAILED/);
  assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
 }
});
test("copy failure leaves quarantine source untouched",async()=>{
 const {adapter,calls,classes}=makeAdapter({copyError:new Error("copy unavailable")});
 await assert.rejects(adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 }),/copy unavailable/);
 assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
});
test("promotion retains quarantine source until database publication commits",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 const result=await adapter.promoteQuarantinedObject({
  sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"clean",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256
 });
 assert.equal(result.sourceRetained,true);
 assert.equal(result.sourceObjectKey,`quarantine/${documentId}/${versionId}`);
 assert.equal(calls.some(command=>command instanceof classes.DeleteObjectCommand),false);
});

test("quarantine reads require explicit authorization and a valid private object key",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 await assert.rejects(adapter.readQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,authorized:false}),/STORAGE_SCAN_READ_FORBIDDEN/);
 await assert.rejects(adapter.readQuarantineObject({objectKey:"documents/../../public",authorized:true}),/STORAGE_OBJECT_KEY_INVALID/);
 assert.equal(calls.length,0);
 const body=await adapter.readQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,authorized:true});
 assert.equal(typeof body[Symbol.asyncIterator],"function");
 assert.ok(calls[0] instanceof classes.GetObjectCommand);
 assert.deepEqual(calls[0].input,{Bucket:"obektika-private-test",Key:`quarantine/${documentId}/${versionId}`});
});


test("quarantine object retrieval has a bounded abortable request", async () => {
 let receivedSignal;
 class PutObjectCommand { constructor(input) { this.input=input; } }
 class HeadObjectCommand { constructor(input) { this.input=input; } }
 class GetObjectCommand { constructor(input) { this.input=input; } }
 class DeleteObjectCommand { constructor(input) { this.input=input; } }
 class CopyObjectCommand { constructor(input) { this.input=input; } }
 const client={send:(_command,options)=>new Promise((_resolve,reject)=>{
  receivedSignal=options.abortSignal;
  options.abortSignal.addEventListener("abort",()=>reject(options.abortSignal.reason),{once:true});
 })};
 const adapter=createS3CompatibleDocumentStorageAdapter({
  client,bucket:"obektika-private-test",readTimeoutMs:1000,
  commands:{PutObjectCommand,HeadObjectCommand,GetObjectCommand,DeleteObjectCommand,CopyObjectCommand},
  presignPutObject:async()=> "https://storage.example/upload",
  presignGetObject:async()=> "https://storage.example/download",enabled:true
 });
 await assert.rejects(adapter.readQuarantineObject({
  objectKey:`quarantine/${documentId}/${versionId}`,authorized:true
 }),error=>error?.code==="STORAGE_READ_TIMEOUT");
 assert.equal(receivedSignal.aborted,true);
});

test("quarantine body streaming remains bounded after S3 response headers arrive", async () => {
 let rejectNext;
 let destroyed = false;
 const body = {
  [Symbol.asyncIterator]() {
   return {
    next: () => new Promise((_resolve,reject) => { rejectNext=reject; }),
    return: async () => ({done:true})
   };
  },
  destroy(error) {
   destroyed = true;
   rejectNext?.(error);
  }
 };
 class PutObjectCommand { constructor(input) { this.input=input; } }
 class HeadObjectCommand { constructor(input) { this.input=input; } }
 class GetObjectCommand { constructor(input) { this.input=input; } }
 class DeleteObjectCommand { constructor(input) { this.input=input; } }
 class CopyObjectCommand { constructor(input) { this.input=input; } }
 const client={send:async()=>({Body:body})};
 const adapter=createS3CompatibleDocumentStorageAdapter({
  client,bucket:"obektika-private-test",readTimeoutMs:1000,
  commands:{PutObjectCommand,HeadObjectCommand,GetObjectCommand,DeleteObjectCommand,CopyObjectCommand},
  presignPutObject:async()=> "https://storage.example/upload",
  presignGetObject:async()=> "https://storage.example/download",enabled:true
 });
 const stream=await adapter.readQuarantineObject({
  objectKey:`quarantine/${documentId}/${versionId}`,authorized:true
 });
 await assert.rejects((async()=>{for await (const _chunk of stream) {}})(),
  error=>error?.code==="STORAGE_READ_TIMEOUT");
 assert.equal(destroyed,true);
});

test("storage rejects unsafe quarantine read timeout configuration", () => {
 assert.throws(()=>createS3CompatibleDocumentStorageAdapter({enabled:true,readTimeoutMs:500}),/STORAGE_READ_TIMEOUT_INVALID/);
});

test("server-side quarantine hashing returns the trusted digest and rejects unauthorized or mismatched objects",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 await assert.rejects(adapter.hashQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,authorized:false}),/STORAGE_SCAN_READ_FORBIDDEN/);
 const result=await adapter.hashQuarantineObject({objectKey:`quarantine/${documentId}/${versionId}`,expectedContentLength:1024,authorized:true});
 assert.deepEqual(result,{sha256Hex:scannedSha256,contentLength:1024,contentType:"application/pdf"});
 assert.ok(calls.some(command=>command instanceof classes.GetObjectCommand));
});
test("manual-review approval permits private promotion and download without mislabeling scan as clean",async()=>{
 const {adapter}=makeAdapter();
 const sourceObjectKey=`quarantine/${documentId}/${versionId}`;
 const promoted=await adapter.promoteQuarantinedObject({sourceObjectKey,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"not_scanned",reviewStatus:"approved",expectedContentLength:1024,expectedSha256Hex:scannedSha256});
 assert.equal(promoted.objectKey,objectKey);
 const signed=await adapter.createPrivateDownloadUrl({objectKey,authorized:true,scanStatus:"not_scanned",reviewStatus:"approved"});
 assert.equal(signed.downloadUrl,"https://storage.example/download");
});
test("manual-review files cannot be promoted or downloaded before approval",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 await assert.rejects(adapter.promoteQuarantinedObject({sourceObjectKey:`quarantine/${documentId}/${versionId}`,destinationObjectKey:objectKey,
  authorized:true,scanStatus:"not_scanned",reviewStatus:"pending_review",expectedContentLength:1024,expectedSha256Hex:scannedSha256}),/STORAGE_DOCUMENT_NOT_RELEASED/);
 await assert.rejects(adapter.createPrivateDownloadUrl({objectKey,authorized:true,scanStatus:"not_scanned",reviewStatus:"pending_review"}),/STORAGE_DOCUMENT_NOT_RELEASED/);
 assert.equal(calls.length,0);
});


test("orphaned published-object deletion requires privilege and an exact documents UUID key",async()=>{
 const {adapter,calls,classes}=makeAdapter();
 await assert.rejects(adapter.deleteOrphanedPublishedObject({objectKey,privileged:false}),/STORAGE_DELETE_FORBIDDEN/);
 await assert.rejects(adapter.deleteOrphanedPublishedObject({objectKey:`quarantine/${documentId}/${versionId}`,privileged:true}),/STORAGE_DELETE_SCOPE_FORBIDDEN/);
 await assert.rejects(adapter.deleteOrphanedPublishedObject({objectKey:"documents/../../public",privileged:true}),/STORAGE_DELETE_SCOPE_FORBIDDEN/);
 assert.equal(calls.length,0);
 assert.deepEqual(await adapter.deleteOrphanedPublishedObject({objectKey,privileged:true}),{deleted:true});
 assert.ok(calls[0] instanceof classes.DeleteObjectCommand);
 assert.deepEqual(calls[0].input,{Bucket:"obektika-private-test",Key:objectKey});
});
