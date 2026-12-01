const fs=require('node:fs');const path=require('node:path');const {createRequire}=require('node:module');
const parser=createRequire(path.resolve(__dirname,'../../frontend/package.json'))('@babel/parser');
try{parser.parse(fs.readFileSync(0,'utf8'),{sourceType:'unambiguous',plugins:['jsx','typescript']});process.stdout.write('Syntax accepted');}catch(error){process.stderr.write(error.message);process.exitCode=1;}
