#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/md5.h>
#include <openssl/rand.h>

#if 2147483647L+1L == -2147483648L
typedef long long32;
typedef unsigned long ulong32;
#else
typedef int long32;
typedef unsigned int ulong32;
#endif


#ifdef _MSC_VER
#pragma comment(lib, "libeay32.lib")
#pragma comment(lib, "ssleay32.lib")
#endif

/* 256位 ECC */
#define A  "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"
#define B  "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"
#define P  "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"
#define Gx "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
#define Gy "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"
#define Nc "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"


/* 1032位 RSA */
unsigned char N0[0x81*2+1];
unsigned char E0[0x81*2+1];
unsigned char N1[0x81*2+1];
unsigned char D1[0x81*2+1];

/*
   为避免因BN_bn2bin()左对齐填充而导致的bug，
   请在程序中把所有对BN_bn2bin()的调用改成对BN_bn2binpad()的调用。
 */
int BN_bn2binpad(BIGNUM *bn, unsigned char buf[], int buf_len)
{
   int bn_size, offset;
   bn_size = BN_num_bytes(bn);
   offset = buf_len - bn_size;
   if(offset < 0)
      return 0;
   memset(buf, 0, buf_len);
   BN_bn2bin(bn, buf+offset);
   return buf_len;
}

void dump_hex(unsigned char *p, int n, unsigned char *q)
{
   int i;
   for(i=0; i<n; i++)
   {
      sprintf((char *)&q[i*2], "%02X", p[i]);
   }
   q[i*2] = '\0';
}

void scan_hex(unsigned char *p, int n, unsigned char *q)
{
   int i;
   for(i=0; i<n; i++)
   {
      sscanf((char *)&p[i*2], "%02hhX", &q[i]);
   }
}

//#1_begin------------
/* 将hex字符串(0x81*2个字符)转成大数存入*bn */
void h2b(unsigned char *hx, BIGNUM **bn)
{
   unsigned char t[0x81];
   scan_hex(hx, 0x81, t);
   *bn = BN_new();
   BN_bin2bn(t, 0x81, *bn);
}

/* RSA原始运算: out = in^exp mod mod (使用BN_mod_exp) */
int rsaraw(unsigned char *in, int il, unsigned char *out,
           BIGNUM *mod, BIGNUM *exp, BN_CTX *c)
{
   BIGNUM *x = BN_new(), *y = BN_new();
   int n;
   BN_bin2bn(in, il, x);
   BN_mod_exp(y, x, exp, mod, c);
   n = BN_bn2binpad(y, out, il);
   BN_free(x);
   BN_free(y);
   return n;
}
//#1_end==============


int main()
{
   unsigned char c[0x81*2+1], ksign[0x20*2+1], kcrypt[0x20*2+1];
   unsigned char hex[0x400], buf[0x400];
   unsigned char bufin[0x81+3], bufout[0x81+3];
   int return_len;

   ulong32 ticks;
   EC_GROUP *group;
   BN_CTX *ctx;
   EC_POINT *G, *T, *R0;
   BIGNUM *p, *a, *b, *n, *gx, *gy, *tx, *ty;
   BIGNUM *m, *d1, *k, *r, *s;
   BIGNUM *c_bn, *ksign_bn, *kcrypt_bn;

   p = BN_new();
   a = BN_new();
   b = BN_new();
   n = BN_new();
   gx = BN_new();
   gy = BN_new();
   tx = BN_new();
   ty = BN_new();
   m =  BN_new();
   d1 = BN_new();
   k = BN_new();
   r = BN_new();
   s = BN_new();
   c_bn = BN_new();
   ksign_bn = BN_new();
   kcrypt_bn = BN_new();

   gets(N0);
   gets(E0);
   gets(N1);
   gets(D1);
   gets(c);
   gets(ksign);
   gets(kcrypt);

   //#2_begin------------
   {
      unsigned char cb[0x81], cs[0x81], mb[0x20];
      unsigned char kb1[0x20], kb2[0x20];
      BIGNUM *w, *e1, *e2, *f1, *f2;
      BIGNUM *u1, *u2, *u3, *u4;
      EC_POINT *q1, *q2;
      int rv;

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
      /* --- OpenSSL 1.1+/3.x: use BN_mod_exp for RSA --- */
      BIGNUM *bn_n0, *bn_e0, *bn_n1, *bn_d1;
      BN_CTX *rctx = BN_CTX_new();
      h2b(N0, &bn_n0);
      h2b(E0, &bn_e0);
      h2b(N1, &bn_n1);
      h2b(D1, &bn_d1);

      /* ② RSA decrypt */
      scan_hex(c, 0x81, cb);
      rsaraw(cb, 0x81, buf, bn_n1, bn_d1, rctx);
#else
      /* --- OpenSSL 1.0.x: use RSA_* API --- */
      RSA *ra, *rb;

      /* ② RSA decrypt */
      {
         unsigned char tb[0x81];
         BIGNUM *bn;
         ra = RSA_new();
         scan_hex(N1, 0x81, tb); bn = BN_new(); BN_bin2bn(tb, 0x81, bn); ra->n = bn;
         scan_hex(D1, 0x81, tb); bn = BN_new(); BN_bin2bn(tb, 0x81, bn); ra->d = bn;
         ra->flags |= RSA_FLAG_NO_BLINDING;
         ra->flags &= ~RSA_FLAG_CACHE_PUBLIC;
         ra->flags &= ~RSA_FLAG_CACHE_PRIVATE;
         scan_hex(c, 0x81, cb);
         rv = RSA_private_decrypt(0x81, cb, buf, ra, RSA_NO_PADDING);
         if(rv < 0) { RSA_free(ra); goto done; }
      }
#endif

      /* --- ③④ extract R0.x and d1 --- */
      BN_bin2bn(&buf[0x41], 0x20, tx);
      BN_bin2bn(&buf[0x61], 0x20, d1);

      /* --- ⑤ setup ECC curve, recover R0 point --- */
      BN_hex2bn(&p, P);
      BN_hex2bn(&a, A);
      BN_hex2bn(&b, B);
      BN_hex2bn(&n, Nc);
      BN_hex2bn(&gx, Gx);
      BN_hex2bn(&gy, Gy);

      group = EC_GROUP_new(EC_GFp_mont_method());
      ctx = BN_CTX_new();
      EC_GROUP_set_curve_GFp(group, p, a, b, ctx);

      G = EC_POINT_new(group);
      EC_POINT_set_affine_coordinates_GFp(group, G, gx, gy, ctx);
      EC_GROUP_set_generator(group, G, n, BN_value_one());

      R0 = EC_POINT_new(group);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
      if(!EC_POINT_set_compressed_coordinates_GFp(group, R0, tx, 0, ctx))
         goto done;
#else
      if(!EC_POINT_set_compressed_coordinates_GFp(group, R0, tx, 0, ctx))
      { RSA_free(ra); goto done; }
#endif

      /* --- ⑥ extract ciphertext r, s --- */
      BN_bin2bn(&buf[1], 0x20, r);
      BN_bin2bn(&buf[0x21], 0x20, s);

      /* --- ⑦ recover plaintext m = s / (d1 * r_pt).x mod n --- */
      q1 = EC_POINT_new(group);
      if(!EC_POINT_set_compressed_coordinates_GFp(group, q1, r, 0, ctx))
      {
         EC_POINT_free(q1);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
         goto done;
#else
         RSA_free(ra); goto done;
#endif
      }

      q2 = EC_POINT_new(group);
      EC_POINT_mul(group, q2, NULL, q1, d1, ctx);

      u3 = BN_new();
      u4 = BN_new();
      EC_POINT_get_affine_coordinates_GFp(group, q2, u3, u4, ctx);
      EC_POINT_free(q1);
      EC_POINT_free(q2);
      BN_free(u4);

      u1 = BN_new();
      BN_mod_inverse(u1, u3, n, ctx);
      BN_mod_mul(m, s, u1, n, ctx);
      BN_free(u3);
      BN_free(u1);

      /* --- ⑧ MD5 of m → h --- */
      memset(buf, 0, 0x81);
      BN_bn2binpad(m, mb, 0x20);
      MD5(mb, 0x20, &buf[0x10]);
      w = BN_new();
      BN_bin2bn(buf, 0x20, w);

      /* --- ⑨ clear buf --- */
      memset(buf, 0, 0x81);

      /* --- ⑩ ECC sign --- */
      scan_hex(ksign, 0x20, kb1);
      BN_bin2bn(kb1, 0x20, ksign_bn);

      T = EC_POINT_new(group);
      EC_POINT_mul(group, T, ksign_bn, NULL, NULL, ctx);

      e1 = BN_new();
      e2 = BN_new();
      u4 = BN_new();
      EC_POINT_get_affine_coordinates_GFp(group, T, e1, u4, ctx);
      BN_free(u4);

      u2 = BN_new();
      u1 = BN_new();
      BN_mod_mul(u2, e1, d1, n, ctx);
      BN_mod_add(u2, u2, w, n, ctx);
      BN_mod_inverse(u1, ksign_bn, n, ctx);
      BN_mod_mul(e2, u2, u1, n, ctx);

      BN_bn2binpad(e1, &buf[0x41], 0x20);
      BN_bn2binpad(e2, &buf[0x61], 0x20);

      BN_free(e1);
      BN_free(e2);
      BN_free(u2);
      BN_free(u1);

      /* --- ⑪ ECC encrypt --- */
      scan_hex(kcrypt, 0x20, kb2);
      BN_bin2bn(kb2, 0x20, kcrypt_bn);

      EC_POINT_mul(group, T, kcrypt_bn, NULL, NULL, ctx);

      f1 = BN_new();
      f2 = BN_new();
      u4 = BN_new();
      EC_POINT_get_affine_coordinates_GFp(group, T, f1, u4, ctx);

      EC_POINT_mul(group, T, NULL, R0, kcrypt_bn, ctx);
      u2 = BN_new();
      EC_POINT_get_affine_coordinates_GFp(group, T, u2, u4, ctx);
      BN_free(u4);

      BN_mod_mul(f2, m, u2, n, ctx);
      BN_free(u2);

      BN_bn2binpad(f1, &buf[1], 0x20);
      BN_bn2binpad(f2, &buf[0x21], 0x20);

      BN_free(f1);
      BN_free(f2);
      BN_free(w);

      /* --- ⑫ RSA encrypt buf --- */
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
      rsaraw(buf, 0x81, cs, bn_n0, bn_e0, rctx);
      BN_free(bn_n0); BN_free(bn_e0);
      BN_free(bn_n1); BN_free(bn_d1);
      BN_CTX_free(rctx);
#else
      {
         unsigned char tb[0x81];
         BIGNUM *bn;
         rb = RSA_new();
         scan_hex(N0, 0x81, tb); bn = BN_new(); BN_bin2bn(tb, 0x81, bn); rb->n = bn;
         scan_hex(E0, 0x81, tb); bn = BN_new(); BN_bin2bn(tb, 0x81, bn); rb->e = bn;
         rb->flags |= RSA_FLAG_NO_BLINDING;
         rb->flags &= ~RSA_FLAG_CACHE_PUBLIC;
         rb->flags &= ~RSA_FLAG_CACHE_PRIVATE;
         rv = RSA_public_encrypt(0x81, buf, cs, rb, RSA_NO_PADDING);
         if(rv < 0) { RSA_free(rb); RSA_free(ra); goto done; }
         RSA_free(rb);
      }
      RSA_free(ra);
#endif

      /* --- ⑬ output --- */
      dump_hex(cs, 0x81, hex);
      printf("%s\n", hex);

      goto done;
   }
   //#2_end==============
done:
   EC_GROUP_free(group);
   BN_CTX_free(ctx);
   EC_POINT_free(G);
   if(T != NULL)
      EC_POINT_free(T);
   if(R0 != NULL)
      EC_POINT_free(R0);
   BN_free(p);
   BN_free(a);
   BN_free(b);
   BN_free(n);
   BN_free(gx);
   BN_free(gy);
   BN_free(tx);
   BN_free(ty);
   BN_free(m);
   BN_free(d1);
   BN_free(r);
   BN_free(s);
   BN_free(c_bn);
   BN_free(ksign_bn);
   BN_free(kcrypt_bn);
}
