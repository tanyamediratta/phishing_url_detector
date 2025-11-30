// content_script.js
(function() {
function percentExternalAnchors() {
const anchors = Array.from(document.getElementsByTagName('a'));
if (anchors.length === 0) return 0;
const host = location.hostname;
const ext = anchors.filter(a => {
try { const u = new URL(a.href); return u.hostname !== host; } catch(e) { return false; }
});
return (ext.length / anchors.length) * 100;
}


const payload = {
anchor_external_pct: percentExternalAnchors(),
has_iframes: document.getElementsByTagName('iframe').length > 0,
has_forms: document.getElementsByTagName('form').length > 0,
favicon_domain_diff: (() => {
const links = Array.from(document.getElementsByTagName('link'));
const fav = links.find(l => l.rel && l.rel.toLowerCase().includes('icon'));
if (!fav) return false;
try { const u = new URL(fav.href); return u.hostname !== location.hostname; } catch(e) { return false; }
})()
};


// send to background if needed
chrome.runtime.sendMessage({ action: 'dom_features', data: payload });
})();