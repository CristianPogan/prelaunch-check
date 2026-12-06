// Post-quantum readiness rules (PQ001–PQ007). Same contract as rules.js: pure functions over [{path, text}].
// These are not leaks. They are the settings in your own code that decide whether you can use post-quantum
// cryptography, plus a note on where classical signatures and keys live. Severity is medium or info.

const PQ_SITE = 'https://www.pogan-cristian.com';
const PQ_GUIDE = `${PQ_SITE}/post-quantum-encryption-small-business`;

export const PQ_RULES = {
  PQ001: {
    severity: 'medium', title: 'Node.js version without post-quantum TLS',
    why: 'Node.js 20 and earlier bundle OpenSSL 3.0, which has no ML-KEM. Calls your server makes to other services over HTTPS cannot use post-quantum key exchange.',
    fix: 'Move to Node.js 22.20 or later, or 24.5 or later: the official builds bundle OpenSSL 3.5. Update package.json "engines", .nvmrc and your Dockerfile together.',
    guide: PQ_GUIDE,
  },
  PQ002: {
    severity: 'info', title: 'Login tokens signed with RSA or elliptic-curve keys',
    why: 'RS256, PS256 and ES256 signatures are not quantum-resistant, and NIST plans to deprecate these algorithms. Nothing breaks today; the work is to be able to switch.',
    fix: 'Publish keys through a JWKS endpoint with key IDs so you can rotate algorithms without a release. Move to ML-DSA when your auth provider supports it.',
    guide: PQ_GUIDE,
  },
  PQ003: {
    severity: 'info', title: 'Library that only does classical public-key cryptography',
    why: 'This library implements RSA or elliptic-curve cryptography only. Code that uses it will need a replacement or a wrapper when you move to post-quantum algorithms.',
    fix: 'Note where it is used. Prefer your platform\'s built-in crypto (Node.js crypto, WebCrypto) or a maintained library with ML-KEM and ML-DSA support for new code.',
    guide: PQ_GUIDE,
  },
  PQ004: {
    severity: 'medium', title: 'TLS settings that rule out post-quantum key exchange',
    why: 'This setting limits key exchange to classical groups or TLS 1.2. Hybrid post-quantum key exchange (X25519MLKEM768) needs TLS 1.3 and has to be in the allowed list.',
    fix: 'Allow TLS 1.3 and put X25519MLKEM768 first in the list of groups (for example in nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1). Needs OpenSSL 3.5 or later.',
    guide: PQ_GUIDE,
  },
  PQ005: {
    severity: 'medium', title: 'AWS load balancer policy without post-quantum key exchange',
    why: 'AWS Application and Network Load Balancers offer post-quantum key exchange only with a security policy whose name contains "PQ". The console default has it; the default for the CLI, CloudFormation and CDK (ELBSecurityPolicy-2016-08) does not.',
    fix: 'Switch the listener to a post-quantum policy such as ELBSecurityPolicy-TLS13-1-2-PQ-2025-09, which still accepts TLS 1.2 clients.',
    guide: PQ_GUIDE,
  },
  PQ006: {
    severity: 'medium', title: 'SSH key exchange pinned to classical algorithms',
    why: 'This KexAlgorithms line replaces OpenSSH\'s defaults and leaves out the post-quantum methods (mlkem768x25519-sha256, sntrup761x25519-sha512). Recent OpenSSH clients warn about connections like this.',
    fix: 'Put mlkem768x25519-sha256 and sntrup761x25519-sha512 first in the list, or delete the line to use OpenSSH\'s defaults.',
    guide: `${PQ_SITE}/ssh-post-quantum-key-exchange-warning`,
  },
  PQ007: {
    severity: 'info', title: 'New P-256 key generated in code',
    why: 'Google encourages moving server keys away from ECDSA P-256, and Chrome will stop trusting certificate authorities with P-256 keys from 15 March 2027.',
    fix: 'For new keys, prefer P-384, or plan for ML-DSA. If the key is for a certificate, check its issuer as well.',
    guide: `${PQ_SITE}/chrome-p256-certificate-deadline`,
  },
};

const CODE_FILE = /\.(m?[jt]sx?|cjs|py|go|rb|php)$/i;
const PQ_TEST_PATH = /(^|\/)(__tests__|tests?|spec|fixtures?|__mocks__)\/|\.(test|spec)\.[cm]?[jt]sx?$/i;
const CLASSICAL_LIBS = ['node-forge', 'jsrsasign', 'elliptic', 'node-rsa', 'eccrypto', 'secp256k1'];

function nodeMajor(spec) {
  const m = String(spec).match(/(\d+)/);
  return m ? Number(m[1]) : null;
}

function eachLine(text, fn) { text.split(/\r?\n/).forEach((l, i) => fn(l, i + 1)); }

export function checkPq(files, out) {
  for (const f of files) {
    const { path, text } = f;
    if (PQ_TEST_PATH.test(path)) continue; // test fixtures are not your settings
    const name = path.split('/').pop();

    // PQ001: Node.js version pins
    if (name === 'package.json') {
      let pkg = null; try { pkg = JSON.parse(text); } catch { /* not JSON */ }
      const spec = pkg && pkg.engines && pkg.engines.node;
      if (spec) {
        const major = nodeMajor(spec);
        if (major !== null && major < 22) out.push({ id: 'PQ001', path, line: lineOf(text, '"node"'), detail: `engines.node "${spec}"` });
      }
      // PQ003: classical-only crypto libraries in dependencies
      if (pkg) for (const dep of Object.keys({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) })) {
        if (CLASSICAL_LIBS.includes(dep)) out.push({ id: 'PQ003', path, line: lineOf(text, `"${dep}"`), detail: dep });
      }
    }
    if (name === '.nvmrc' || name === '.node-version') {
      const major = nodeMajor(text.trim());
      if (major !== null && major < 22 && /^\s*v?\d/.test(text)) out.push({ id: 'PQ001', path, line: 1, detail: text.trim().slice(0, 20) });
    }
    if (/^Dockerfile/i.test(name) || /\.dockerfile$/i.test(name)) eachLine(text, (l, n) => {
      const m = l.match(/^\s*FROM\s+(?:--platform=\S+\s+)?node:(\d+)/i);
      if (m && Number(m[1]) < 22) out.push({ id: 'PQ001', path, line: n, detail: l.trim().slice(0, 60) });
    });
    if (name === 'netlify.toml') eachLine(text, (l, n) => {
      const m = l.match(/NODE_VERSION\s*=\s*"?v?(\d+)/);
      if (m && Number(m[1]) < 22) out.push({ id: 'PQ001', path, line: n, detail: `NODE_VERSION ${m[1]}` });
    });

    // PQ002 and PQ007: algorithms in code
    if (CODE_FILE.test(path)) eachLine(text, (l, n) => {
      if (/\b(alg|algorithm)s?\s*[:=]\s*\[?\s*['"](RS256|RS384|RS512|PS256|ES256|ES256K)['"]/.test(l)) {
        out.push({ id: 'PQ002', path, line: n, detail: l.match(/['"](RS256|RS384|RS512|PS256|ES256|ES256K)['"]/)[1] });
      }
      if (/(namedCurve\s*:\s*['"](P-256|prime256v1|secp256r1)['"])|(generateKeyPair(Sync)?\(\s*['"]ec['"][^)]*prime256v1)/.test(l)) {
        out.push({ id: 'PQ007', path, line: n, detail: 'P-256' });
      }
      // PQ004 in Node.js TLS options
      const curve = l.match(/ecdhCurve\s*:\s*['"]([^'"]+)['"]/);
      if (curve && !/MLKEM/i.test(curve[1]) && curve[1] !== 'auto') out.push({ id: 'PQ004', path, line: n, detail: `ecdhCurve "${curve[1]}"` });
      if (/maxVersion\s*:\s*['"]TLSv1\.2['"]/.test(l)) out.push({ id: 'PQ004', path, line: n, detail: "maxVersion 'TLSv1.2'" });
    });

    // PQ004: nginx and Apache
    if (/\.conf$/i.test(path) || name === 'nginx.conf') eachLine(text, (l, n) => {
      const s = l.replace(/#.*/, '');
      const curve = s.match(/^\s*ssl_ecdh_curve\s+([^;]+);/);
      if (curve && !/MLKEM/i.test(curve[1]) && curve[1].trim() !== 'auto') out.push({ id: 'PQ004', path, line: n, detail: `ssl_ecdh_curve ${curve[1].trim()}` });
      const proto = s.match(/^\s*ssl_protocols\s+([^;]+);/);
      if (proto && !/TLSv1\.3/.test(proto[1])) out.push({ id: 'PQ004', path, line: n, detail: `ssl_protocols ${proto[1].trim()}` });
      const ap = s.match(/^\s*SSLOpenSSLConfCmd\s+(Curves|Groups)\s+(\S+)/i);
      if (ap && !/MLKEM/i.test(ap[2])) out.push({ id: 'PQ004', path, line: n, detail: `SSLOpenSSLConfCmd ${ap[1]} ${ap[2]}` });
    });

    // PQ005: AWS load balancer policies in Terraform, CloudFormation, CDK
    if (/\.(tf|ya?ml|json|[jt]s)$/i.test(path)) eachLine(text, (l, n) => {
      const m = l.match(/(ssl_policy|SslPolicy|sslPolicy)\s*[:=]\s*['"]?(ELBSecurityPolicy[\w-]*)/);
      if (m && !/-PQ-/i.test(m[2])) out.push({ id: 'PQ005', path, line: n, detail: m[2] });
    });

    // PQ006: OpenSSH configuration
    if (/(^|\/)(sshd?_config|ssh_config)(\.d\/[^/]+)?$|\.ssh\/config$|(^|\/)sshd_config\.d\//.test(path)) eachLine(text, (l, n) => {
      const m = l.replace(/#.*/, '').match(/^\s*KexAlgorithms\s+(\S+)/i);
      if (m && !/^[+^-]/.test(m[1]) && !/(mlkem768x25519-sha256|sntrup761x25519-sha512)/.test(m[1])) out.push({ id: 'PQ006', path, line: n, detail: m[1].slice(0, 80) });
    });
  }
}

function lineOf(text, needle) {
  const i = text.indexOf(needle);
  return i < 0 ? 1 : text.slice(0, i).split('\n').length;
}
