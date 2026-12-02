"""Optional local acceptance check: Python Playwright + /usr/bin/chromium."""
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import json, os
base=Path(__file__).resolve().parent
url=(base/'index.html').as_uri()
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox','--disable-dev-shm-usage'])
    reports=[]
    for w,h in [(1440,900),(390,844)]:
        context=browser.new_context(viewport={'width':w,'height':h},reduced_motion='reduce')
        page=context.new_page(); errors=[]; outbound=[]
        page.on('pageerror',lambda exc:errors.append(str(exc)))
        page.on('request',lambda req:outbound.append(req.url) if req.url.startswith(('http:','https:','ws:','wss:')) else None)
        page.goto(url);page.keyboard.press('Tab');expect(page.get_by_role('link',name='Skip to chat workspace')).to_be_focused()
        page.keyboard.press('Enter');expect(page.locator('#main')).to_be_focused()
        page.locator('#main').evaluate('(n)=>n.blur()');page.mouse.move(1,1)
        page.screenshot(path=str(base/('desktop-home.png' if w>800 else 'mobile-home.png')))
        assert page.evaluate('document.documentElement.scrollWidth===innerWidth')
        expect(page.get_by_role('textbox')).to_have_accessible_name('Your question about the sample project')
        if w<800:
            menu=page.get_by_role('button',name='Open navigation');menu.click()
            expect(page.get_by_role('dialog',name='Workspace navigation')).to_be_visible()
            assert page.locator('#drawer').evaluate("d=>d.matches(':modal')")
            page.keyboard.press('Escape');expect(menu).to_be_focused();menu.click()
        page.get_by_role('button',name='Feed',exact=True).click()
        page.evaluate("() => new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))")
        expect(page.locator('#main')).to_be_focused()
        expect(page.get_by_text('This area is not implemented in the local prototype.')).to_be_visible()
        page.get_by_role('button',name='Return to chat').click()
        page.get_by_role('button',name='02 What still needs review?').click()
        expect(page.get_by_text('The remaining check is keyboard focus order',exact=False)).to_be_visible()
        cite=page.get_by_role('button',name='[2] Shift handoff',exact=True)
        cite.click()
        expect(page.get_by_role('heading',name='Shift handoff',exact=True)).to_be_visible()
        if w<800:assert page.locator('#mobilepanel').evaluate("d=>d.matches(':modal')")
        page.screenshot(path=str(base/('desktop-reader.png' if w>800 else 'mobile-reader.png')))
        page.keyboard.press('Escape');expect(cite).to_be_focused()
        page.locator('#act').click();expect(page.get_by_text('Read Shift handoff',exact=True)).to_be_visible()
        page.get_by_role('button',name='Close',exact=True).click();expect(page.locator('#act')).to_be_focused()
        page.get_by_role('textbox').fill('<em>literal</em>');page.get_by_role('button',name='Ask',exact=True).click()
        expect(page.locator('.uservalue').last).to_have_text('<em>literal</em>')
        assert not page.locator('.uservalue em').count()
        page.locator('#src').click();page.get_by_role('button',name='01 / Pilot brief').click()
        page.get_by_role('button',name='Close',exact=True).click();expect(page.locator('#src')).to_be_focused()
        # Neither a previous unsent draft nor custom validity may travel to a new conversation.
        box=page.get_by_role('textbox')
        box.fill('   ');page.locator('#send').click()
        assert box.evaluate('e=>e.validity.customError')
        page.locator('#fresh').click()
        expect(box).to_have_value('');assert not box.evaluate('e=>e.validity.customError')
        box.fill('private unsent draft')
        if w<800:page.locator('#menub').click()
        page.get_by_role('button',name='What still needs review?',exact=True).click()
        page.evaluate("() => new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))")
        expect(page.locator('#main')).to_be_focused()
        expect(box).to_have_value('')
        # Changing form factors closes the context panel without losing keyboard focus.
        page.locator('#src').click()
        page.set_viewport_size({'width':390 if w>800 else 1440,'height':h})
        expect(page.locator('#src')).to_be_focused()
        expect(page.locator('#reader')).not_to_be_visible()
        expect(page.locator('#mobilepanel')).not_to_be_visible()
        page.set_viewport_size({'width':w,'height':h})
        page.locator('#limitlink').click();expect(page.locator('#limits')).to_be_visible()
        page.keyboard.press('Escape');expect(page.locator('#limitlink')).to_be_focused()
        page.goto('about:blank');page.goto(url+'#limitations');expect(page.locator('#limits')).to_be_visible()
        assert not errors,errors
        assert not outbound,outbound
        reports.append({'viewport':[w,h],'result':'pass','page_errors':errors,'external_page_requests':outbound})
        context.close()
    print(json.dumps(reports,indent=2));browser.close()
