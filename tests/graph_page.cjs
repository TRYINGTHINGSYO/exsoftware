// Exercise the production renderer without running application startup.
const assert = require('node:assert/strict');
const js = require('node:fs').readFileSync(__dirname + '/../src/exsoftware/ui/static/app.js','utf8');
const body = js.split('function _graphTable')[1].split('\n}')[0];
const render = require('node:vm').runInNewContext('(function _graphTable' + body + '\n})', {
  esc: String, state: {selectedKind:'evidence',selectedId:'row-400'}
});
const report = {evidence:Array.from({length:401}, (_,i)=>({id:'row-'+i}))};
assert(!render(report,'evidence').includes('row-400'));
assert(render(report,'evidence',1).includes('Page 2 of 3'));
const tail = render(report,'evidence',2);
assert(tail.includes('row-400') && tail.includes('aria-pressed="true"'));
assert(tail.includes('disabled>Next'));
assert(!render({evidence:report.evidence.slice(0,200)},'evidence').includes('data-page'));
console.log('Graph pagination passed');
