import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../../../", import.meta.url);
const read = name => fs.readFileSync(fileURLToPath(new URL(name, root)), "utf8");

for (const portal of ["admin.html", "partner.html", "company.html"]) {
  test(portal + " exposes per-account notification cleanup only when notifications exist", () => {
    const html = read(portal);
    assert.ok(html.includes('id="obNotifyDeleteAll" type="button" hidden>Удалить все</button>'),
      "delete-all action must exist but start hidden");
    assert.ok(html.includes('document.getElementById("obNotifyDeleteAll").hidden=!(data.total>0);'),
      "delete-all action must stay hidden when the account has no notifications");
    assert.ok(html.includes('confirm("Удалить все уведомления этого аккаунта? Это действие нельзя отменить.")'),
      "deletion must require an explicit confirmation");
    assert.ok(html.includes('"/notifications",{method:"DELETE"}'),
      "deletion must use the authenticated notification endpoint");
  });
}
