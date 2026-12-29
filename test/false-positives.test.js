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

test('PHP taint does not bleed across separate class methods (PHP-002)', () => {
  const sample = [
    '<?php',
    'class BlogController {',
    '  public function upload() {',
    '    $res = $_FILES["file"];',
    '    $fullPath = $res["tmp_name"];',
    '    return $fullPath;',
    '  }',
    '  private function renderFragment($relPath) {',
    '    $fullPath = __DIR__ . "/" . $relPath;',
    '    require $fullPath;',
    '  }',
    '}',
    '?>',
  ].join('\n');
  const res = scanSource(sample, { filePath: 'BlogController.php', language: 'php' });
  assert.equal(res.findings.some((f) => f.ruleId === 'PHP-002'), false);
});

test('INJ-002 skips parameterized PHP implode() builders with bound $params', () => {
  const sample = [
    '<?php',
    '$updates = ["status = :status", "updated_at = NOW()"];',
    '$sql = "UPDATE career_applications SET " . implode(", ", $updates) . " WHERE id = :id";',
    'Database::query($sql, $params);',
    '?>',
  ].join('\n');
  const res = scanSource(sample, { filePath: 'Model.php', language: 'php' });
  assert.equal(res.findings.some((f) => f.ruleId === 'INJ-002'), false);
});

test('INJ-008 skips restoring a previously saved innerHTML value', () => {
  const sample = [
    'var origIcon = iconEl ? iconEl.innerHTML : "";',
    'iconEl.innerHTML = "<polyline></polyline>";',
    'setTimeout(function () {',
    '  if (iconEl) iconEl.innerHTML = origIcon;',
    '}, 2000);',
  ].join('\n');
  const res = scanSource(sample, { filePath: 'main.js', language: 'javascript' });
  assert.equal(res.findings.some((f) => f.ruleId === 'INJ-008'), false);
});
