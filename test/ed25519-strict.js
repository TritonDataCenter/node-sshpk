var test = require('tape').test;

var sshpk = require('../lib/index');
var Buffer = require('safer-buffer').Buffer;

var BASEPOINT = Buffer.from(
    '5866666666666666666666666666666666666666666666666666666666666666', 'hex');
var ORDER = Buffer.from(
    'edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010', 'hex');

var SMALL_ORDER = [
	'0000000000000000000000000000000000000000000000000000000000000000',
	'0100000000000000000000000000000000000000000000000000000000000000',
	'26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
	'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
	'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'
];

function sshString(b) {
	var l = Buffer.alloc(4);
	l.writeUInt32BE(b.length, 0);
	return (Buffer.concat([l, b]));
}

function edKey(A) {
	var blob = Buffer.concat([sshString(Buffer.from('ssh-ed25519')),
	    sshString(A)]);
	return (sshpk.parseKey(blob, 'rfc4253'));
}

function verifies(key, msg, raw) {
	var v = key.createVerify('sha512');
	v.update(msg);
	return (v.verify(sshpk.parseSignature(raw, 'ed25519', 'raw')));
}

function addOrder(S) {
	var out = Buffer.alloc(32);
	var carry = 0;
	for (var i = 0; i < 32; ++i) {
		var t = S[i] + ORDER[i] + carry;
		out[i] = t & 0xff;
		carry = t >> 8;
	}
	return (out);
}

test('identity key does not verify a forged signature', function (t) {
	var one = Buffer.alloc(32);
	one[0] = 1;
	var forged = Buffer.concat([BASEPOINT, one]);
	var key = edKey(one);
	t.notOk(verifies(key, 'transfer 100 to attacker', forged));
	t.notOk(verifies(key, 'admin=true', forged));
	t.end();
});

test('every small-order key is rejected', function (t) {
	var one = Buffer.alloc(32);
	one[0] = 1;
	var forged = Buffer.concat([BASEPOINT, one]);
	SMALL_ORDER.forEach(function (h) {
		[0, 0x80].forEach(function (sign) {
			var A = Buffer.from(h, 'hex');
			A[31] |= sign;
			t.notOk(verifies(edKey(A), 'msg', forged),
			    'A=' + A.toString('hex'));
		});
	});
	t.end();
});

test('honest signatures still verify', function (t) {
	var priv = sshpk.generatePrivateKey('ed25519');
	var pub = priv.toPublic();
	for (var i = 0; i < 20; ++i) {
		var msg = 'message ' + i;
		var s = priv.createSign('sha512');
		s.update(msg);
		var sig = s.sign();
		var v = pub.createVerify('sha512');
		v.update(msg);
		t.ok(v.verify(sig), msg);
		var w = pub.createVerify('sha512');
		w.update(msg + 'x');
		t.notOk(w.verify(sig), 'tampered ' + msg);
	}
	t.end();
});

test('small-order R is rejected', function (t) {
	var priv = sshpk.generatePrivateKey('ed25519');
	var s = priv.createSign('sha512');
	s.update('msg');
	var raw = s.sign().toBuffer('raw');
	SMALL_ORDER.forEach(function (h) {
		var bad = Buffer.concat([Buffer.from(h, 'hex'), raw.slice(32)]);
		t.notOk(verifies(priv.toPublic(), 'msg', bad), 'R=' + h);
	});
	t.end();
});

test('S = L is rejected', function (t) {
	var priv = sshpk.generatePrivateKey('ed25519');
	var s = priv.createSign('sha512');
	s.update('msg');
	var raw = s.sign().toBuffer('raw');
	var bad = Buffer.concat([raw.slice(0, 32), ORDER]);
	t.notOk(verifies(priv.toPublic(), 'msg', bad));
	t.end();
});

test('S + L is rejected', function (t) {
	var priv = sshpk.generatePrivateKey('ed25519');
	var s = priv.createSign('sha512');
	s.update('msg');
	var raw = s.sign().toBuffer('raw');
	var malleated = Buffer.concat([raw.slice(0, 32), addOrder(raw.slice(32))]);
	t.ok(verifies(priv.toPublic(), 'msg', raw));
	t.notOk(verifies(priv.toPublic(), 'msg', malleated));
	t.end();
});
