// The offline page's reader has no DOM, file-system or network dependencies.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(__dirname + '/../docs/adg-review.html', 'utf8');
assert.ok(html.includes("connect-src 'none'"));
assert.doesNotMatch(html, /innerHTML|localStorage|sessionStorage|fetch\(|XMLHttpRequest|<script src=/);
const code = html.match(/<script id="reader">([\s\S]+?)<\/script>/)[1];
const {parseFile, compare} = vm.runInNewContext(code+'\n;({parseFile,compare})', {});
const parse = (name, body) => parseFile(name, typeof body === 'string' ? body : JSON.stringify(body));
const py = data => parse('requirements.txt', data);
const req = 'demo-helper==1 --hash=sha256:';
const rows = compare(py(req+'a'.repeat(64)+'\nopenia>=2'),py(req+'b'.repeat(64)+'\nlegacy'));
assert.equal(rows.length,3);
assert.ok(rows.some(r=>r.change==='Removed'));
assert.ok(rows.some(r=>r.change==='Added' && r.notes.join().includes('openai')));
assert.ok(rows.some(r=>r.change==='Changed' && r.notes.join().includes('Same version')));
assert.equal(compare(py('openai==1'),null)[0].notes.length,1);
const pkg = value => parse('package.json',{scripts:{postinstall:value},dependencies:{tool:'file:PRIVATE'}});
const changes=compare(pkg('SECRET'),pkg('old'));
assert.ok(changes.some(r=>r.change==='Changed' && r.name==='postinstall'));
assert.doesNotMatch(JSON.stringify(changes), /SECRET|PRIVATE/);
const npm = hash=>parse('package-lock.json',{lockfileVersion:3,packages:{'node_modules/a':{
  name:'tool',version:'1.0.0',integrity:hash,resolved:'https://user:PRIVATE@private.invalid/',hasInstallScript:true}}});
const npmRow=compare(npm('sha512-a'),npm('sha512-b'))[0];
assert.ok(npmRow.notes.length>=4);
assert.doesNotMatch(JSON.stringify(npmRow),/PRIVATE/);
const go = 'example.org/sample v1.0.0 h1:' + 'a'.repeat(43) + '=';
assert.equal(parse('go.sum',go+'\n'+go.replace(' h1:','/go.mod h1:')).size,2);
assert.equal(parse('composer.lock',{packages:[{name:'vendor/demo',version:'v1.0'}],'packages-dev':[]}).size,1);
assert.equal(parse('packages.lock.json',{version:1,dependencies:{net8:{example:{type:'Direct',resolved:'1.0'}}}}).size,1);
for(const line of ['--index-url PRIVATE','demo @ https://private.invalid','a==1\nA==2','x; marker','x'.repeat(4194305)])
  assert.throws(()=>py(line));
for(const value of ['{}','{"dependencies":{"a":"1","a":"2"}}','{"dependencies":{"a":"1","\\u0061":"2"}}'])
  assert.throws(()=>parse('package.json',value));
assert.throws(()=>parse('unknown',go));
assert.throws(()=>parse('package-lock.json',{lockfileVersion:1}));
assert.throws(()=>py(Array.from({length:5001},(_,i)=>'p'+i+'==1').join('\n')));
console.log('Six offline formats, comparison, privacy, invalid input and limits passed.');
