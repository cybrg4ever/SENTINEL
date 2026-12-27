import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { createRequire } from 'node:module';
import { chromium } from 'playwright';

const require = createRequire(import.meta.url);
const root = resolve('storybook-static');
const addonRequire = createRequire(require.resolve('@storybook/addon-a11y/package.json'));
const axePath = addonRequire.resolve('axe-core/axe.min.js');
const mime = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json','.svg':'image/svg+xml','.png':'image/png','.woff2':'font/woff2'};
await stat(resolve(root,'iframe.html'));
const server = createServer(async (req,res) => {
  try {
    const path = decodeURIComponent(new URL(req.url,'http://127.0.0.1').pathname);
    const file = resolve(root,'.'+(path==='/'?'/index.html':path));
    if (!file.startsWith(root+sep)) {res.writeHead(403).end();return;}
    const body = await readFile(file);
    res.writeHead(200,{'Content-Type':mime[extname(file)]??'application/octet-stream'}).end(body);
  } catch {res.writeHead(404).end();}
});
await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
const origin = 'http://127.0.0.1:'+server.address().port;
const stories = [
  ['sentinel-components--buttons','Open report'],
  ['sentinel-components--status','Needs review'],
  ['sentinel-components--metric','Imported reports'],
  ['sentinel-components--loading','Loading report preview'],
  ['sentinel-components--empty','No reports yet'],
  ['sentinel-foundations--icons','Icon system'],
  ['sentinel-foundations--motion','Motion and accessibility'],
];
let browser;
try {
  browser = await chromium.launch({
    ...(process.env.CHROMIUM_EXECUTABLE ? {executablePath:process.env.CHROMIUM_EXECUTABLE} : {}),
    headless:true,
  });
  const failures=[];
  for (const width of [320,390,768,1280]) {
    const page=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});
    await page.route('**/*',r=>r.request().url().startsWith(origin+'/')?r.continue():r.abort());
    const pageErrors=[];
    page.on('pageerror',err=>pageErrors.push(err.message));
    for (const [id,expected] of stories) {
      try{
        pageErrors.length=0;
        await page.goto(origin+'/iframe.html?id='+id+'&viewMode=story');
        const preview=page.locator('.sentinel-preview');
        await preview.waitFor({timeout:15000});
        assert((await preview.innerText()).includes(expected),'Expected preview content is absent');
        assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Horizontal document overflow');
        if (!await page.evaluate(()=>Boolean(window.axe))) await page.addScriptTag({path:axePath});
        // Storybook's addon may already be running an audit. Wait for it
        // rather than starting a competing scan in the same document.
        const violations=await page.evaluate(async()=>{
          for(let attempt=0;attempt<30;attempt++){
            try{
              const result=await window.axe.run('.sentinel-preview',{
                runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']},
              });
              return result.violations.map(v=>({id:v.id,impact:v.impact,targets:v.nodes.map(n=>n.target)}));
            }catch(error){
              if(!String(error).includes('Axe is already running'))throw error;
              await new Promise(resolve=>setTimeout(resolve,150));
            }
          }
          throw new Error('Timed out waiting for the Storybook accessibility audit');
        });
        assert.deepEqual(violations,[],'Automated accessibility violations');
        if(id.endsWith('--icons')) {
          assert.equal(await page.locator('.foundation-icon svg').count(),16);
          await page.getByRole('radio',{name:'24px'}).check();
          assert.equal(await page.locator('.foundation-icon svg').first().getAttribute('width'),'24');
        }
        if(id.endsWith('--motion')){
          const open=page.getByRole('button',{name:'Open sample report'});
          await open.click();
          await page.getByRole('dialog').waitFor();
          assert.equal(await page.locator('dialog').evaluate(el=>getComputedStyle(el).animationName),'none');
          await page.keyboard.press('Escape');
          await page.getByRole('dialog').waitFor({state:'hidden'});
          await page.waitForFunction(()=>document.activeElement?.hasAttribute('data-open'));
          await page.emulateMedia({reducedMotion:'no-preference'});
          await open.click();
          assert.equal(await page.locator('dialog').evaluate(el=>getComputedStyle(el).animationName),'foundation-enter');
          await page.getByRole('button',{name:'Dismiss'}).click();
          await page.getByRole('checkbox',{name:'Reduce motion in this preview'}).check();
          await open.click();
          assert.equal(await page.locator('dialog').evaluate(el=>getComputedStyle(el).animationName),'none');
          await page.getByRole('button',{name:'Dismiss'}).click();
          await page.getByRole('button',{name:'Confirm sample'}).click();
          assert.equal(await page.getByRole('status').innerText(),'Sample confirmed');
          await page.emulateMedia({reducedMotion:'reduce'});
        }
        assert.deepEqual(pageErrors,[],'Browser page errors');
        console.log('PASS',width,id);
      }catch(error){
        failures.push({width,id,error:String(error)});
        console.error('FAIL',width,id,String(error));
      }
    }
    await page.close();
  }
  console.log(`${stories.length*4-failures.length}/${stories.length*4} cases passed.`);
  if(failures.length)process.exitCode=1;
}finally{
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
}
