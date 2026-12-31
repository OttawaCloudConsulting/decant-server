<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Oracle for Composer version parsing and ordering, using the composer/semver
// library bundled inside the installed Composer PHAR.

declare(strict_types=1);

function findComposerPhar(): string {
    $candidates = [];
    $envBin = getenv('COMPOSER_BIN');
    if (is_string($envBin) && $envBin !== '') {
        $candidates[] = $envBin;
    }
    $path = getenv('PATH');
    if (is_string($path)) {
        foreach (explode(PATH_SEPARATOR, $path) as $dir) {
            if ($dir !== '') {
                $candidates[] = $dir . DIRECTORY_SEPARATOR . 'composer';
                $candidates[] = $dir . DIRECTORY_SEPARATOR . 'composer.phar';
            }
        }
    }
    $home = getenv('HOME');
    if (is_string($home) && $home !== '') {
        $candidates[] = $home . '/.local/bin/composer';
        $candidates[] = $home . '/.local/bin/composer.phar';
    }
    $candidates[] = '/usr/local/bin/composer';
    $candidates[] = '/usr/bin/composer';
    foreach ($candidates as $cand) {
        $real = realpath($cand);
        if ($real !== false && is_file($real)) {
            return $real;
        }
    }
    fwrite(STDERR, "oracle-composer.php: could not locate composer PHAR (set COMPOSER_BIN)\n");
    exit(1);
}

$pharPath = findComposerPhar();
Phar::loadPhar($pharPath, 'composer.phar');
require 'phar://composer.phar/vendor/autoload.php';

$semverVersion = 'unknown';
$installedRaw = @file_get_contents('phar://composer.phar/vendor/composer/installed.json');
if ($installedRaw !== false) {
    $installed = json_decode($installedRaw, true);
    foreach (($installed['packages'] ?? $installed ?? []) as $pkg) {
        if (($pkg['name'] ?? '') === 'composer/semver') {
            $semverVersion = (string) ($pkg['version'] ?? 'unknown');
            break;
        }
    }
}

$vp = new \Composer\Semver\VersionParser();

/**
 * Normalize a version string using Composer\Semver\VersionParser, rejecting
 * non-version syntax (whitespace, commas, aliases, @stability flags) and
 * non-numeric dev-* branch names that Comparator cannot totally order.
 */
function normalizeVersion(\Composer\Semver\VersionParser $vp, string $s): ?string {
    if ($s === '' || preg_match('/[\x00-\x20\x7f,@]/', $s)) {
        return null;
    }
    if (stripos($s, 'dev-') === 0 || $s === 'master' || $s === 'trunk' || $s === 'default') {
        return null;
    }
    try {
        $norm = $vp->normalize($s);
    } catch (\Throwable $e) {
        return null;
    }
    if (strpos($norm, 'dev-') === 0) {
        return null;
    }
    return $norm;
}

function cmpNormalized(string $a, string $b): int {
    if (\Composer\Semver\Comparator::equalTo($a, $b)) {
        return 0;
    }
    if (\Composer\Semver\Comparator::lessThan($a, $b)) {
        return -1;
    }
    if (\Composer\Semver\Comparator::greaterThan($a, $b)) {
        return 1;
    }
    throw new \RuntimeException("incomparable normalized versions: $a vs $b");
}

$raw = stream_get_contents(STDIN);
$req = json_decode($raw ?: '{}', true);
if (!is_array($req)) {
    fwrite(STDERR, "oracle-composer.php: invalid JSON input\n");
    exit(1);
}

$op = $req['op'] ?? '';
$res = [
    'composer_semver' => $semverVersion,
    'php' => PHP_VERSION,
];

if ($op === 'valid') {
    $valid = [];
    foreach ($req['versions'] ?? [] as $v) {
        $valid[] = normalizeVersion($vp, (string) $v) !== null;
    }
    $res['valid'] = $valid;
} elseif ($op === 'order') {
    $versions = $req['versions'] ?? [];
    $norm = [];
    foreach ($versions as $i => $v) {
        $n = normalizeVersion($vp, (string) $v);
        if ($n === null) {
            fwrite(STDERR, "oracle-composer.php: invalid version in order: $v\n");
            exit(1);
        }
        $norm[$i] = $n;
    }
    $indices = array_keys($norm);
    usort($indices, static function (int $a, int $b) use ($norm): int {
        return cmpNormalized($norm[$a], $norm[$b]);
    });
    $ranks = array_fill(0, count($versions), 0);
    $rank = 0;
    for ($k = 0; $k < count($indices); $k++) {
        if ($k > 0 && cmpNormalized($norm[$indices[$k - 1]], $norm[$indices[$k]]) !== 0) {
            $rank++;
        }
        $ranks[$indices[$k]] = $rank;
    }
    $res['ranks'] = $ranks;
} elseif ($op === 'contains') {
    $answers = [];
    foreach ($req['jobs'] ?? [] as $job) {
        $set = $job['set'] ?? [];
        $all = !empty($set['All']);
        $exact = $set['Exact'] ?? [];
        $ranges = $set['Ranges'] ?? [];
        $out = '';
        foreach ($job['versions'] ?? [] as $v) {
            if ($all) {
                $out .= 'T';
                continue;
            }
            $nv = normalizeVersion($vp, (string) $v);
            if ($nv === null) {
                $out .= 'E';
                continue;
            }
            $matched = false;
            $hasErr = false;
            foreach ($exact as $e) {
                $ne = normalizeVersion($vp, (string) $e);
                if ($ne === null) {
                    $hasErr = true;
                    continue;
                }
                if (cmpNormalized($nv, $ne) === 0) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) {
                foreach ($ranges as $rg) {
                    $intro = (string) ($rg['Introduced'] ?? '');
                    $fixed = (string) ($rg['Fixed'] ?? '');
                    $last = (string) ($rg['LastAffected'] ?? '');
                    if ($fixed !== '' && $last !== '') {
                        $hasErr = true;
                        continue;
                    }
                    $unknown = false;
                    $outside = false;
                    if ($intro !== '') {
                        $ni = normalizeVersion($vp, $intro);
                        if ($ni === null) {
                            $unknown = true;
                        } elseif (cmpNormalized($nv, $ni) < 0) {
                            $outside = true;
                        }
                    }
                    if (!$outside && $fixed !== '') {
                        $nf = normalizeVersion($vp, $fixed);
                        if ($nf === null) {
                            $unknown = true;
                        } elseif (cmpNormalized($nv, $nf) >= 0) {
                            $outside = true;
                        }
                    }
                    if (!$outside && $last !== '') {
                        $nl = normalizeVersion($vp, $last);
                        if ($nl === null) {
                            $unknown = true;
                        } elseif (cmpNormalized($nv, $nl) > 0) {
                            $outside = true;
                        }
                    }
                    if ($outside) {
                        continue;
                    }
                    if ($unknown) {
                        $hasErr = true;
                        continue;
                    }
                    $matched = true;
                    break;
                }
            }
            $out .= $matched ? 'T' : ($hasErr ? 'E' : 'F');
        }
        $answers[] = $out;
    }
    $res['answers'] = $answers;
} else {
    fwrite(STDERR, "oracle-composer.php: unknown op $op\n");
    exit(1);
}

echo json_encode($res, JSON_UNESCAPED_SLASHES) . "\n";
