/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Published keys and what has to come out of them, from spec/vectors. Everybody knows these keys,
 * so nothing may ever be protected with them.
 */

#ifndef NONA_MEASURE_PUBLISHED_H
#define NONA_MEASURE_PUBLISHED_H

/* 02-cryptography.txt: the keys of draft-ietf-lake-edhoc-psk-11, Appendix B, and their secret. */
#define PRIVATE_I "09972dfef1eaab926ec96e8005fed29f70ffbf4e361c3a061a7acdb5170c10e5"
#define PUBLIC_I "7ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db"
#define PRIVATE_R "1e1c8f2df1aa7110b39f33ba5ea8dccf31411eb33d4f9a094cf65192d335a7a3"
#define PUBLIC_R "ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83"
#define SHARED "873ac486ce08a601338ebcedf0cfbde1080bb7ac7fc83d7dc6ac86cbdcf657dd"
/* RFC 9529, section 4.2.3: no point of the curve has this x-coordinate. */
#define NO_POINT "a04e73601df544a70ba7ea1e57030f7d4b4eb7f673924e58d54ca77a5e7d4d4a"

/* 01-signatures.txt: RFC 6979, Appendix A.2.5. The message is "sample". */
#define SIGNING_KEY "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
#define VERIFYING_KEY                                                                              \
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"                           \
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
#define SIGNATURE                                                                                  \
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"                             \
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"

/* 02-edhoc.txt, "as Nona does it": a whole handshake, message by message. */
#define OWN_ID_NODE "9c"
#define OWN_ID_HEAD "d1e7"
#define RANDOM_NODE "d7f49b24bf4c74d0554463217f743ce0369e962a0fdd6b4a65db5a317a52b5af"
#define RANDOM_HEAD "cb1fd0e37d37ca06abe44a6e47c896bb31062a70124f9bb56715d87c1dfb63ed"
#define KEY_NAME "2f81"
#define SHARED_KEY "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
#define CREDENTIAL_NODE "a202676b69746368656e08a101a2010402422f81"
#define CREDENTIAL_HEAD "a20266686561642d3108a101a2010402422f81"
#define MESSAGE_1 "040258202d185dad162a4169673d4458a5ad5a8c61879e1ca92649b43a5b3d691adc8d3f419c"
#define MESSAGE_2 "5823ee8fe9ca0539cb0df94720fd0c3ac8d59fca5de80ac194d6ac4a63ce037a11167d5410"
#define MESSAGE_3 "4cb8086ffb187802b7d1bb535b"
#define MESSAGE_4 "487751141245d69819"
#define MASTER_SECRET "66f865b5756948f7b5aa950459c32c6d"
#define MASTER_SALT "7d179709d2bccde8"
#define NEXT_KEY "c9ee40a32e56e7aa0e6554295d7f622f31a510018ee158c51d84616c5405ada9"
#define NEXT_KEY_NAME "53d0"

/*
 * 03-node.txt, the simulated node: the digest of its firmware, then the question how warm it is,
 * and the same once more to follow it. The answer is 21.5 degrees. The questions name the
 * descriptor, so they fit only to a node with this digest.
 */
#define FIRMWARE "999ce8e6acce82fc5d38c0175b2e97f02daee2488e68391a4edab83a0b5de7ea"
#define QUESTION "01b473684c6c0131"
#define QUESTION_TO_FOLLOW "01605473684c6c0131"
#define ANSWER "45ff8118d7"

#endif /* NONA_MEASURE_PUBLISHED_H */
