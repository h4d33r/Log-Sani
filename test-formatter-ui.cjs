"use strict";
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const nodes = new Map();
function node() {
  return {value:'',checked:true,children:[],ownText:'',handlers:{},classList:{add(){},toggle(){}},
    get textContent(){return this.ownText+this.children.map(c=>c.textContent).join('');},
    set textContent(value){this.ownText=value;this.children=[];},
    appendChild(child){this.children.push(child);},replaceChildren(...children){this.ownText='';this.children=children;},
    addEventListener(name,fn){this.handlers[name]=fn;},setAttribute(){},contains(){return false;}};
}
const get=id=>{if(!nodes.has(id))nodes.set(id,node());return nodes.get(id);};
get('formatterMode').value='auto';get('formatterHeadingColor').value='blue';
let copied;
const context={document:{getElementById:get,createElement:node,createDocumentFragment:node},window:{getSelection:()=>null},navigator:{clipboard:{write:async values=>{copied=values;}}},Blob,ClipboardItem:class {constructor(data){this.data=data;}}};
vm.createContext(context);
vm.runInContext(fs.readFileSync(__dirname+'/formatter-engine.js','utf8'),context);
const code=fs.readFileSync(__dirname+'/formatter-ui.js','utf8').replace(/\}\)\(\);\s*$/, 'this.uiTest={pieces,applyStyle,select:(start,end)=>selectedRange={start,end}};})();');
vm.runInContext(code,context);
(async()=>{
  get('formatterInput').value='AppName\n<script>alert(1)</script>\nThreatScore\n80';
  get('formatBtn').handlers.click();
  const text=get('formatterOutput').textContent;
  assert.ok(text.startsWith('AppName: <script>'));
  context.uiTest.select(9,20);context.uiTest.applyStyle('bold');
  context.uiTest.select(12,24);context.uiTest.applyStyle('highlight');
  assert.equal(get('formatterOutput').textContent,text);
  assert.ok(context.uiTest.pieces().some(p=>p.bold&&p.highlight));
  context.uiTest.select(14,16);context.uiTest.applyStyle('clear');
  assert.equal(get('formatterOutput').textContent,text);
  await get('copyStyledFormattedBtn').handlers.click();
  assert.equal(await copied[0].data['text/plain'].text(),text);
  const html=await copied[0].data['text/html'].text();
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;'));
  assert.ok(html.includes('background-color:#ffe28a'));
  assert.ok(html.includes('font-weight:700'));
  get('resetFormattedStylesBtn').handlers.click();
  assert.ok(context.uiTest.pieces().every(p=>!p.bold&&!p.highlight));
  console.log('Styling pipeline checks passed: overlapping selections, clearing, unchanged text, escaped rich copy, plain-text clipboard and reset.');
})().catch(error=>{console.error(error);process.exitCode=1;});
