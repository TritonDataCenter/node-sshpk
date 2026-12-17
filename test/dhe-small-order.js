var test = require('tape').test;

var sshpk = require('../lib/index');
var fs = require('fs');
var path = require('path');
var Buffer = require('safer-buffer').Buffer;

var testDir = path.join(__dirname, 'assets');

/* X25519 encodings of the small-order points, including u >= p. */
var SMALL_ORDER = [
	'0000000000000000000000000000000000000000000000000000000000000000',
	'0100000000000000000000000000000000000000000000000000000000000000',
	'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
	'5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
	'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'
];

var C_KEY, C2_KEY;

test('setup', function (t) {
	C_KEY = sshpk.parsePrivateKey(fs.readFileSync(
	    path.join(testDir, 'id_ed25519'))).derive('curve25519');
	C2_KEY = sshpk.parsePrivateKey(fs.readFileSync(
	    path.join(testDir, 'id_ed255192'))).derive('curve25519');
	t.end();
});

test('honest curve25519 agreement still works', function (t) {
	var a = C_KEY.createDH().computeSecret(C2_KEY.toPublic());
	var b = C2_KEY.createDH().computeSecret(C_KEY.toPublic());
	t.strictEqual(a.toString('hex'), b.toString('hex'));
	t.strictEqual(a.toString('hex'), '912d2d35f5229926b25a197e19295e9e' +
	    '3656191a3e98c1bfd1e494de3a406c66');
	t.end();
});

test('small-order curve25519 public values are rejected', function (t) {
	SMALL_ORDER.forEach(function (h) {
		[0, 0x80].forEach(function (top) {
			var peer = sshpk.parseKey(C2_KEY.toPublic().toBuffer('rfc4253'),
			    'rfc4253');
			var u = Buffer.from(h, 'hex');
			u[31] |= top;
			peer.part.A.data = u;
			t.throws(function () {
				C_KEY.createDH().computeSecret(peer);
			}, /small-order/, 'u=' + u.toString('hex'));
		});
	});
	t.end();
});
