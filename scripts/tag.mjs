import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

const client = readFileSync("client.min.js");
const digest = createHash("sha384").update(client).digest("base64");
const tag = '<script defer data-errors src="/_signals/v1.js" integrity="sha384-'+digest+'" referrerpolicy="no-referrer"></script>';
mkdirSync("dist", {recursive:true});
writeFileSync("worker/client.txt",client);
writeFileSync("worker/tag.txt",tag+"\n");
writeFileSync("dist/snippet.html",tag+"\n");
console.log(tag);
