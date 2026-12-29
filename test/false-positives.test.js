import test from 'node:test';
import assert from 'node:assert/strict';

import { scanSource } from '../src/index.js';

test('PHP-002 ignores "required" / "requirements" in strings and array keys, still flags LFI', () => {
  const benign = [
    '<?php',
    '$name = $_GET["name"];',
    '$fail("Title is required for item " . $name);',
    '$params = [":requirements" => $name, "requirements_text" => $name];',
    '?>',
  ].join('\n');
  const benignRes = scanSource(benign, { filePath: 'ctrl.php', language: 'php' });
  assert.equal(benignRes.findings.some((f) => f.ruleId === 'PHP-002'), false);

  const vuln = [
    '<?php',
    '$page = $_GET["page"];',
    'include($page . ".php");',
    '?>',
  ].join('\n');
  const vulnRes = scanSource(vuln, { filePath: 'vuln.php', language: 'php' });
  assert.equal(vulnRes.findings.some((f) => f.ruleId === 'PHP-002'), true);
});

test('PHP-001 skips safe proc_open with bypass_shell => true, still flags system()', () => {
  const safe = [
    '<?php',
    '$process = @proc_open($cmdArgs, $descriptors, $pipes, null, $env, ["bypass_shell" => true]);',
    '?>',
  ].join('\n');
  const safeRes = scanSource(safe, { filePath: 'maint.php', language: 'php' });
  assert.equal(safeRes.findings.some((f) => f.ruleId === 'PHP-001'), false);

  const vuln = '<?php\nsystem("ls " . $_POST["dir"]);\n?>';
  const vulnRes = scanSource(vuln, { filePath: 'vuln.php', language: 'php' });
  assert.equal(vulnRes.findings.some((f) => f.ruleId === 'PHP-001'), true);
});

test('INJ-002 ignores error_log, DOM URLs, textContent, HTML form actions, and fwrite backups', () => {
  const phpBenign = [
    '<?php',
    'error_log("Navigation update failed: " . $e->getMessage());',
    'error_log("Page delete error: " . $e->getMessage());',
    'fwrite($handle, "INSERT INTO `" . $safeTable . "` VALUES ...");',
    '<form action="<?= url("/admin/users/delete/" . $id) ?>">',
    '?>',
  ].join('\n');
  const phpRes = scanSource(phpBenign, { filePath: 'view.php', language: 'php' });
  assert.equal(phpRes.findings.some((f) => f.ruleId === 'INJ-002'), false);

  const jsBenign = [
    'form.action = BASE_URL + "/delete/" + catId;',
    'fetch(BASE + "/delete/" + id);',
    'subtitleEl.textContent = "Update destination route " + label;',
  ].join('\n');
  const jsRes = scanSource(jsBenign, { filePath: 'ui.js', language: 'javascript' });
  assert.equal(jsRes.findings.some((f) => f.ruleId === 'INJ-002'), false);

  const vulnSql = 'const sql = "SELECT * FROM users WHERE name = \'" + userName + "\'";';
  const vulnRes = scanSource(vulnSql, { filePath: 'db.js', language: 'javascript' });
  assert.equal(vulnRes.findings.some((f) => f.ruleId === 'INJ-002'), true);
});

test('INJ-008 ignores empty strings and static HTML/SVG literals, still flags dynamic innerHTML', () => {
  const benign = [
    'folderFilter.innerHTML = \'<option value="all">All Folders</option>\';',
    'gridEl.innerHTML = "";',
    'iconEl.innerHTML = \'<polyline points="20 6 9 17 4 12"></polyline>\';',
  ].join('\n');
  const benignRes = scanSource(benign, { filePath: 'picker.js', language: 'javascript' });
  assert.equal(benignRes.findings.some((f) => f.ruleId === 'INJ-008'), false);

  const vuln = 'el.innerHTML = req.query.bio;';
  const vulnRes = scanSource(vuln, { filePath: 'xss.js', language: 'javascript' });
  assert.equal(vulnRes.findings.some((f) => f.ruleId === 'INJ-008'), true);
});
