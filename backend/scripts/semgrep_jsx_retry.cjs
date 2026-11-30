// Only rewrite JSX text nodes, never executable expressions or string literals.
const fs = require('node:fs');
const path = require('node:path');
const {createRequire} = require('node:module');
const frontendRequire = createRequire(path.resolve(__dirname, '../../frontend/package.json'));
const parser = frontendRequire('@babel/parser');
const source = fs.readFileSync(process.argv[2], 'utf8');
const ast = parser.parse(source, {sourceType:'unambiguous', plugins:['jsx','typescript']});
const edits=[];
function visit(node) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'JSXText') {
    const text=source.slice(node.start,node.end);
    for (const match of text.matchAll(/&(?!#\d+;|#x[\da-fA-F]+;|[A-Za-z][A-Za-z\d]+;)/g)) {
      edits.push(Buffer.byteLength(source.slice(0,node.start+match.index),'utf8'));
    }
  }
  for (const [key,value] of Object.entries(node)) {
    if (['loc','start','end','extra','tokens','comments'].includes(key)) continue;
    if (Array.isArray(value)) value.forEach(visit);
    else if (value && typeof value === 'object') visit(value);
  }
}
visit(ast.program);
const bytes=Buffer.from(source);const pieces=[];let cursor=0;
for(const offset of edits.sort((a,b)=>a-b)){pieces.push(bytes.subarray(cursor,offset+1),Buffer.from('amp;'));cursor=offset+1;}
pieces.push(bytes.subarray(cursor));
process.stdout.write(JSON.stringify({source:Buffer.concat(pieces).toString('utf8'),edits}));
