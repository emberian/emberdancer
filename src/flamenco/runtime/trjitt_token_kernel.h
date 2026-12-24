/* SPDX-License-Identifier: Apache-2.0 */
/* Written by scripts/token_kernel_c.py from Trjitt/Decompile/TokenKernel.lean. Do not edit.
 * What the answers mean is `transfer_instr` and `checked_instr` in Trjitt/Decompile/VerifiedTokenFastPath.lean. */
#ifndef TRJITT_TOKEN_KERNEL_H
#define TRJITT_TOKEN_KERNEL_H

#include <stdint.h>

static inline uint8_t trjitt_token_uint8_dec_eq(uint8_t a, uint8_t b) { return a == b; }
static inline uint8_t trjitt_token_uint64_dec_eq(uint64_t a, uint64_t b) { return a == b; }
static inline uint8_t trjitt_token_uint64_dec_le(uint64_t a, uint64_t b) { return a <= b; }
static inline uint64_t trjitt_token_uint64_add(uint64_t a, uint64_t b) { return a + b; }
static inline uint64_t trjitt_token_uint64_sub(uint64_t a, uint64_t b) { return a - b; }

static inline uint64_t trjitt_token_transfer_cost(uint8_t v_signer_155_, uint8_t v_srcWritable_156_, uint8_t v_dstWritable_157_, uint64_t v_srcLen_158_, uint64_t v_dstLen_159_, uint64_t v_authLen_160_, uint64_t v_sm0_161_, uint64_t v_sm1_162_, uint64_t v_sm2_163_, uint64_t v_sm3_164_, uint64_t v_so0_165_, uint64_t v_so1_166_, uint64_t v_so2_167_, uint64_t v_so3_168_, uint64_t v_have___169_, uint64_t v_del0_170_, uint8_t v_delTag_171_, uint8_t v_state_172_, uint8_t v_native_173_, uint64_t v_dm0_174_, uint64_t v_dm1_175_, uint64_t v_dm2_176_, uint64_t v_dm3_177_, uint8_t v_dstState_178_, uint64_t v_ak0_179_, uint64_t v_ak1_180_, uint64_t v_ak2_181_, uint64_t v_ak3_182_, uint64_t v_srcLamports_183_, uint64_t v_dstLamports_184_, uint8_t v_tag_185_, uint64_t v_ixLen_186_, uint64_t v_amount_187_){
{
uint8_t v___y_189_; uint64_t v___y_190_; uint64_t v___y_194_; uint8_t v___y_195_; uint64_t v___y_196_; 
if (v_signer_155_ == 0)
{
uint64_t v___x_216_; 
v___x_216_ = 0ULL;
return v___x_216_;
}
else
{
if (v_srcWritable_156_ == 0)
{
uint64_t v___x_217_; 
v___x_217_ = 0ULL;
return v___x_217_;
}
else
{
if (v_dstWritable_157_ == 0)
{
uint64_t v___x_218_; 
v___x_218_ = 0ULL;
return v___x_218_;
}
else
{
uint64_t v___x_219_; uint8_t v___x_220_; 
v___x_219_ = 165ULL;
v___x_220_ = trjitt_token_uint64_dec_eq(v_srcLen_158_, v___x_219_);
if (v___x_220_ == 0)
{
uint64_t v___x_221_; 
v___x_221_ = 0ULL;
return v___x_221_;
}
else
{
uint8_t v___x_222_; 
v___x_222_ = trjitt_token_uint64_dec_eq(v_dstLen_159_, v___x_219_);
if (v___x_222_ == 0)
{
uint64_t v___x_223_; 
v___x_223_ = 0ULL;
return v___x_223_;
}
else
{
uint64_t v___x_224_; uint8_t v___x_225_; 
v___x_224_ = 355ULL;
v___x_225_ = trjitt_token_uint64_dec_eq(v_authLen_160_, v___x_224_);
if (v___x_225_ == 0)
{
uint64_t v___x_226_; uint8_t v___x_227_; 
v___x_226_ = 10485760ULL;
v___x_227_ = trjitt_token_uint64_dec_le(v_authLen_160_, v___x_226_);
if (v___x_227_ == 0)
{
uint64_t v___x_228_; 
v___x_228_ = 0ULL;
return v___x_228_;
}
else
{
uint8_t v___x_229_; uint8_t v___x_238_; 
v___x_229_ = 1;
v___x_238_ = trjitt_token_uint8_dec_eq(v_state_172_, v___x_229_);
if (v___x_238_ == 0)
{
uint64_t v___x_239_; 
v___x_239_ = 0ULL;
return v___x_239_;
}
else
{
uint8_t v___x_240_; 
v___x_240_ = trjitt_token_uint8_dec_eq(v_dstState_178_, v___x_229_);
if (v___x_240_ == 0)
{
uint64_t v___x_241_; 
v___x_241_ = 0ULL;
return v___x_241_;
}
else
{
uint8_t v___x_242_; 
v___x_242_ = trjitt_token_uint64_dec_le(v_amount_187_, v_have___169_);
if (v___x_242_ == 0)
{
uint64_t v___x_243_; 
v___x_243_ = 0ULL;
return v___x_243_;
}
else
{
uint8_t v___x_244_; 
v___x_244_ = trjitt_token_uint64_dec_eq(v_sm0_161_, v_dm0_174_);
if (v___x_244_ == 0)
{
uint64_t v___x_245_; 
v___x_245_ = 0ULL;
return v___x_245_;
}
else
{
uint8_t v___x_246_; 
v___x_246_ = trjitt_token_uint64_dec_eq(v_sm1_162_, v_dm1_175_);
if (v___x_246_ == 0)
{
uint64_t v___x_247_; 
v___x_247_ = 0ULL;
return v___x_247_;
}
else
{
uint8_t v___x_248_; 
v___x_248_ = trjitt_token_uint64_dec_eq(v_sm2_163_, v_dm2_176_);
if (v___x_248_ == 0)
{
uint64_t v___x_249_; 
v___x_249_ = 0ULL;
return v___x_249_;
}
else
{
uint8_t v___x_250_; 
v___x_250_ = trjitt_token_uint64_dec_eq(v_sm3_164_, v_dm3_177_);
if (v___x_250_ == 0)
{
uint64_t v___x_251_; 
v___x_251_ = 0ULL;
return v___x_251_;
}
else
{
uint8_t v___x_252_; 
v___x_252_ = trjitt_token_uint64_dec_eq(v_so0_165_, v_ak0_179_);
if (v___x_252_ == 0)
{
uint64_t v___x_253_; 
v___x_253_ = 0ULL;
return v___x_253_;
}
else
{
uint8_t v___x_254_; 
v___x_254_ = trjitt_token_uint64_dec_eq(v_so1_166_, v_ak1_180_);
if (v___x_254_ == 0)
{
uint64_t v___x_255_; 
v___x_255_ = 0ULL;
return v___x_255_;
}
else
{
uint8_t v___x_256_; 
v___x_256_ = trjitt_token_uint64_dec_eq(v_so2_167_, v_ak2_181_);
if (v___x_256_ == 0)
{
uint64_t v___x_257_; 
v___x_257_ = 0ULL;
return v___x_257_;
}
else
{
uint8_t v___x_258_; 
v___x_258_ = trjitt_token_uint64_dec_eq(v_so3_168_, v_ak3_182_);
if (v___x_258_ == 0)
{
uint64_t v___x_259_; 
v___x_259_ = 0ULL;
return v___x_259_;
}
else
{
uint8_t v___x_260_; 
v___x_260_ = trjitt_token_uint8_dec_eq(v_delTag_171_, v___x_229_);
if (v___x_260_ == 0)
{
goto v___jp_230_;
}
else
{
uint8_t v___x_261_; 
v___x_261_ = trjitt_token_uint64_dec_eq(v_del0_170_, v_ak0_179_);
if (v___x_261_ == 0)
{
goto v___jp_230_;
}
else
{
uint64_t v___x_262_; 
v___x_262_ = 0ULL;
return v___x_262_;
}
}
}
}
}
}
}
}
}
}
}
}
}
v___jp_230_:
{
uint8_t v___x_231_; 
v___x_231_ = trjitt_token_uint8_dec_eq(v_native_173_, v___x_229_);
if (v___x_231_ == 0)
{
goto v___jp_198_;
}
else
{
uint8_t v___x_232_; 
v___x_232_ = trjitt_token_uint64_dec_le(v_amount_187_, v_srcLamports_183_);
if (v___x_232_ == 0)
{
uint64_t v___x_233_; 
v___x_233_ = 0ULL;
return v___x_233_;
}
else
{
uint64_t v___x_234_; uint64_t v___x_235_; uint8_t v___x_236_; 
v___x_234_ = 18446744073709551615ULL;
v___x_235_ = trjitt_token_uint64_sub(v___x_234_, v_amount_187_);
v___x_236_ = trjitt_token_uint64_dec_le(v_dstLamports_184_, v___x_235_);
if (v___x_236_ == 0)
{
uint64_t v___x_237_; 
v___x_237_ = 0ULL;
return v___x_237_;
}
else
{
goto v___jp_198_;
}
}
}
}
}
}
else
{
uint64_t v___x_263_; 
v___x_263_ = 0ULL;
return v___x_263_;
}
}
}
}
}
}
v___jp_188_:
{
if (v___y_189_ == 0)
{
return v___y_190_;
}
else
{
uint64_t v___x_191_; uint64_t v___x_192_; 
v___x_191_ = 2ULL;
v___x_192_ = trjitt_token_uint64_add(v___y_190_, v___x_191_);
return v___x_192_;
}
}
v___jp_193_:
{
uint64_t v___x_197_; 
v___x_197_ = trjitt_token_uint64_add(v___y_194_, v___y_196_);
v___y_189_ = v___y_195_;
v___y_190_ = v___x_197_;
goto v___jp_188_;
}
v___jp_198_:
{
uint8_t v___x_199_; uint8_t v___x_200_; 
v___x_199_ = 3;
v___x_200_ = trjitt_token_uint8_dec_eq(v_tag_185_, v___x_199_);
if (v___x_200_ == 0)
{
uint64_t v___x_201_; 
v___x_201_ = 0ULL;
return v___x_201_;
}
else
{
uint64_t v___x_202_; uint8_t v___x_203_; 
v___x_202_ = 9ULL;
v___x_203_ = trjitt_token_uint64_dec_le(v___x_202_, v_ixLen_186_);
if (v___x_203_ == 0)
{
uint64_t v___x_204_; 
v___x_204_ = 0ULL;
return v___x_204_;
}
else
{
uint64_t v___x_205_; uint8_t v___x_206_; 
v___x_205_ = 10485760ULL;
v___x_206_ = trjitt_token_uint64_dec_le(v_ixLen_186_, v___x_205_);
if (v___x_206_ == 0)
{
uint64_t v___x_207_; 
v___x_207_ = 0ULL;
return v___x_207_;
}
else
{
uint8_t v___x_208_; uint8_t v___x_209_; uint64_t v___x_210_; uint8_t v___x_211_; 
v___x_208_ = 1;
v___x_209_ = trjitt_token_uint8_dec_eq(v_delTag_171_, v___x_208_);
v___x_210_ = 0ULL;
v___x_211_ = trjitt_token_uint64_dec_eq(v_amount_187_, v___x_210_);
if (v___x_211_ == 0)
{
uint8_t v___x_212_; uint64_t v___x_213_; 
v___x_212_ = trjitt_token_uint8_dec_eq(v_native_173_, v___x_208_);
v___x_213_ = 76ULL;
if (v___x_212_ == 0)
{
v___y_194_ = v___x_213_;
v___y_195_ = v___x_209_;
v___y_196_ = v___x_210_;
goto v___jp_193_;
}
else
{
uint64_t v___x_214_; 
v___x_214_ = 7ULL;
v___y_194_ = v___x_213_;
v___y_195_ = v___x_209_;
v___y_196_ = v___x_214_;
goto v___jp_193_;
}
}
else
{
uint64_t v___x_215_; 
v___x_215_ = 94ULL;
v___y_189_ = v___x_209_;
v___y_190_ = v___x_215_;
goto v___jp_188_;
}
}
}
}
}
}
}

static inline uint64_t trjitt_token_transfer_checked_cost(uint8_t v_signer_332_, uint8_t v_srcWritable_333_, uint8_t v_dstWritable_334_, uint64_t v_srcLen_335_, uint64_t v_dstLen_336_, uint64_t v_authLen_337_, uint64_t v_sm0_338_, uint64_t v_sm1_339_, uint64_t v_sm2_340_, uint64_t v_sm3_341_, uint64_t v_so0_342_, uint64_t v_so1_343_, uint64_t v_so2_344_, uint64_t v_so3_345_, uint64_t v_have___346_, uint64_t v_del0_347_, uint8_t v_delTag_348_, uint8_t v_state_349_, uint8_t v_native_350_, uint64_t v_dm0_351_, uint64_t v_dm1_352_, uint64_t v_dm2_353_, uint64_t v_dm3_354_, uint8_t v_dstState_355_, uint64_t v_ak0_356_, uint64_t v_ak1_357_, uint64_t v_ak2_358_, uint64_t v_ak3_359_, uint64_t v_srcLamports_360_, uint64_t v_dstLamports_361_, uint8_t v_tag_362_, uint64_t v_ixLen_363_, uint64_t v_amount_364_, uint64_t v_mintLen_365_, uint64_t v_mk0_366_, uint64_t v_mk1_367_, uint64_t v_mk2_368_, uint64_t v_mk3_369_, uint8_t v_mintInit_370_, uint8_t v_mintDecimals_371_, uint8_t v_decimals_372_){
{
uint8_t v___y_374_; uint64_t v___y_375_; uint8_t v___y_379_; uint64_t v___y_380_; uint64_t v___y_381_; 
if (v_signer_332_ == 0)
{
uint64_t v___x_416_; 
v___x_416_ = 0ULL;
return v___x_416_;
}
else
{
if (v_srcWritable_333_ == 0)
{
uint64_t v___x_417_; 
v___x_417_ = 0ULL;
return v___x_417_;
}
else
{
if (v_dstWritable_334_ == 0)
{
uint64_t v___x_418_; 
v___x_418_ = 0ULL;
return v___x_418_;
}
else
{
uint64_t v___x_419_; uint8_t v___x_420_; 
v___x_419_ = 165ULL;
v___x_420_ = trjitt_token_uint64_dec_eq(v_srcLen_335_, v___x_419_);
if (v___x_420_ == 0)
{
uint64_t v___x_421_; 
v___x_421_ = 0ULL;
return v___x_421_;
}
else
{
uint8_t v___x_422_; 
v___x_422_ = trjitt_token_uint64_dec_eq(v_dstLen_336_, v___x_419_);
if (v___x_422_ == 0)
{
uint64_t v___x_423_; 
v___x_423_ = 0ULL;
return v___x_423_;
}
else
{
uint64_t v___x_424_; uint8_t v___x_425_; 
v___x_424_ = 355ULL;
v___x_425_ = trjitt_token_uint64_dec_eq(v_authLen_337_, v___x_424_);
if (v___x_425_ == 0)
{
uint64_t v___x_426_; uint8_t v___x_427_; 
v___x_426_ = 10485760ULL;
v___x_427_ = trjitt_token_uint64_dec_le(v_authLen_337_, v___x_426_);
if (v___x_427_ == 0)
{
uint64_t v___x_428_; 
v___x_428_ = 0ULL;
return v___x_428_;
}
else
{
uint8_t v___x_429_; uint8_t v___x_438_; 
v___x_429_ = 1;
v___x_438_ = trjitt_token_uint8_dec_eq(v_state_349_, v___x_429_);
if (v___x_438_ == 0)
{
uint64_t v___x_439_; 
v___x_439_ = 0ULL;
return v___x_439_;
}
else
{
uint8_t v___x_440_; 
v___x_440_ = trjitt_token_uint8_dec_eq(v_dstState_355_, v___x_429_);
if (v___x_440_ == 0)
{
uint64_t v___x_441_; 
v___x_441_ = 0ULL;
return v___x_441_;
}
else
{
uint8_t v___x_442_; 
v___x_442_ = trjitt_token_uint64_dec_le(v_amount_364_, v_have___346_);
if (v___x_442_ == 0)
{
uint64_t v___x_443_; 
v___x_443_ = 0ULL;
return v___x_443_;
}
else
{
uint8_t v___x_444_; 
v___x_444_ = trjitt_token_uint64_dec_eq(v_sm0_338_, v_dm0_351_);
if (v___x_444_ == 0)
{
uint64_t v___x_445_; 
v___x_445_ = 0ULL;
return v___x_445_;
}
else
{
uint8_t v___x_446_; 
v___x_446_ = trjitt_token_uint64_dec_eq(v_sm1_339_, v_dm1_352_);
if (v___x_446_ == 0)
{
uint64_t v___x_447_; 
v___x_447_ = 0ULL;
return v___x_447_;
}
else
{
uint8_t v___x_448_; 
v___x_448_ = trjitt_token_uint64_dec_eq(v_sm2_340_, v_dm2_353_);
if (v___x_448_ == 0)
{
uint64_t v___x_449_; 
v___x_449_ = 0ULL;
return v___x_449_;
}
else
{
uint8_t v___x_450_; 
v___x_450_ = trjitt_token_uint64_dec_eq(v_sm3_341_, v_dm3_354_);
if (v___x_450_ == 0)
{
uint64_t v___x_451_; 
v___x_451_ = 0ULL;
return v___x_451_;
}
else
{
uint8_t v___x_452_; 
v___x_452_ = trjitt_token_uint64_dec_eq(v_so0_342_, v_ak0_356_);
if (v___x_452_ == 0)
{
uint64_t v___x_453_; 
v___x_453_ = 0ULL;
return v___x_453_;
}
else
{
uint8_t v___x_454_; 
v___x_454_ = trjitt_token_uint64_dec_eq(v_so1_343_, v_ak1_357_);
if (v___x_454_ == 0)
{
uint64_t v___x_455_; 
v___x_455_ = 0ULL;
return v___x_455_;
}
else
{
uint8_t v___x_456_; 
v___x_456_ = trjitt_token_uint64_dec_eq(v_so2_344_, v_ak2_358_);
if (v___x_456_ == 0)
{
uint64_t v___x_457_; 
v___x_457_ = 0ULL;
return v___x_457_;
}
else
{
uint8_t v___x_458_; 
v___x_458_ = trjitt_token_uint64_dec_eq(v_so3_345_, v_ak3_359_);
if (v___x_458_ == 0)
{
uint64_t v___x_459_; 
v___x_459_ = 0ULL;
return v___x_459_;
}
else
{
uint8_t v___x_460_; 
v___x_460_ = trjitt_token_uint8_dec_eq(v_delTag_348_, v___x_429_);
if (v___x_460_ == 0)
{
goto v___jp_430_;
}
else
{
uint8_t v___x_461_; 
v___x_461_ = trjitt_token_uint64_dec_eq(v_del0_347_, v_ak0_356_);
if (v___x_461_ == 0)
{
goto v___jp_430_;
}
else
{
uint64_t v___x_462_; 
v___x_462_ = 0ULL;
return v___x_462_;
}
}
}
}
}
}
}
}
}
}
}
}
}
v___jp_430_:
{
uint8_t v___x_431_; 
v___x_431_ = trjitt_token_uint8_dec_eq(v_native_350_, v___x_429_);
if (v___x_431_ == 0)
{
goto v___jp_383_;
}
else
{
uint8_t v___x_432_; 
v___x_432_ = trjitt_token_uint64_dec_le(v_amount_364_, v_srcLamports_360_);
if (v___x_432_ == 0)
{
uint64_t v___x_433_; 
v___x_433_ = 0ULL;
return v___x_433_;
}
else
{
uint64_t v___x_434_; uint64_t v___x_435_; uint8_t v___x_436_; 
v___x_434_ = 18446744073709551615ULL;
v___x_435_ = trjitt_token_uint64_sub(v___x_434_, v_amount_364_);
v___x_436_ = trjitt_token_uint64_dec_le(v_dstLamports_361_, v___x_435_);
if (v___x_436_ == 0)
{
uint64_t v___x_437_; 
v___x_437_ = 0ULL;
return v___x_437_;
}
else
{
goto v___jp_383_;
}
}
}
}
}
}
else
{
uint64_t v___x_463_; 
v___x_463_ = 0ULL;
return v___x_463_;
}
}
}
}
}
}
v___jp_373_:
{
if (v___y_374_ == 0)
{
return v___y_375_;
}
else
{
uint64_t v___x_376_; uint64_t v___x_377_; 
v___x_376_ = 2ULL;
v___x_377_ = trjitt_token_uint64_add(v___y_375_, v___x_376_);
return v___x_377_;
}
}
v___jp_378_:
{
uint64_t v___x_382_; 
v___x_382_ = trjitt_token_uint64_add(v___y_380_, v___y_381_);
v___y_374_ = v___y_379_;
v___y_375_ = v___x_382_;
goto v___jp_373_;
}
v___jp_383_:
{
uint8_t v___x_384_; uint8_t v___x_385_; 
v___x_384_ = 12;
v___x_385_ = trjitt_token_uint8_dec_eq(v_tag_362_, v___x_384_);
if (v___x_385_ == 0)
{
uint64_t v___x_386_; 
v___x_386_ = 0ULL;
return v___x_386_;
}
else
{
uint64_t v___x_387_; uint8_t v___x_388_; 
v___x_387_ = 10ULL;
v___x_388_ = trjitt_token_uint64_dec_le(v___x_387_, v_ixLen_363_);
if (v___x_388_ == 0)
{
uint64_t v___x_389_; 
v___x_389_ = 0ULL;
return v___x_389_;
}
else
{
uint64_t v___x_390_; uint8_t v___x_391_; 
v___x_390_ = 10485760ULL;
v___x_391_ = trjitt_token_uint64_dec_le(v_ixLen_363_, v___x_390_);
if (v___x_391_ == 0)
{
uint64_t v___x_392_; 
v___x_392_ = 0ULL;
return v___x_392_;
}
else
{
uint64_t v___x_393_; uint8_t v___x_394_; 
v___x_393_ = 82ULL;
v___x_394_ = trjitt_token_uint64_dec_eq(v_mintLen_365_, v___x_393_);
if (v___x_394_ == 0)
{
uint64_t v___x_395_; 
v___x_395_ = 0ULL;
return v___x_395_;
}
else
{
uint8_t v___x_396_; 
v___x_396_ = trjitt_token_uint64_dec_eq(v_mk0_366_, v_sm0_338_);
if (v___x_396_ == 0)
{
uint64_t v___x_397_; 
v___x_397_ = 0ULL;
return v___x_397_;
}
else
{
uint8_t v___x_398_; 
v___x_398_ = trjitt_token_uint64_dec_eq(v_mk1_367_, v_sm1_339_);
if (v___x_398_ == 0)
{
uint64_t v___x_399_; 
v___x_399_ = 0ULL;
return v___x_399_;
}
else
{
uint8_t v___x_400_; 
v___x_400_ = trjitt_token_uint64_dec_eq(v_mk2_368_, v_sm2_340_);
if (v___x_400_ == 0)
{
uint64_t v___x_401_; 
v___x_401_ = 0ULL;
return v___x_401_;
}
else
{
uint8_t v___x_402_; 
v___x_402_ = trjitt_token_uint64_dec_eq(v_mk3_369_, v_sm3_341_);
if (v___x_402_ == 0)
{
uint64_t v___x_403_; 
v___x_403_ = 0ULL;
return v___x_403_;
}
else
{
uint8_t v___x_404_; uint8_t v___x_405_; 
v___x_404_ = 1;
v___x_405_ = trjitt_token_uint8_dec_eq(v_mintInit_370_, v___x_404_);
if (v___x_405_ == 0)
{
uint64_t v___x_406_; 
v___x_406_ = 0ULL;
return v___x_406_;
}
else
{
uint8_t v___x_407_; 
v___x_407_ = trjitt_token_uint8_dec_eq(v_decimals_372_, v_mintDecimals_371_);
if (v___x_407_ == 0)
{
uint64_t v___x_408_; 
v___x_408_ = 0ULL;
return v___x_408_;
}
else
{
uint8_t v___x_409_; uint64_t v___x_410_; uint8_t v___x_411_; 
v___x_409_ = trjitt_token_uint8_dec_eq(v_delTag_348_, v___x_404_);
v___x_410_ = 0ULL;
v___x_411_ = trjitt_token_uint64_dec_eq(v_amount_364_, v___x_410_);
if (v___x_411_ == 0)
{
uint8_t v___x_412_; uint64_t v___x_413_; 
v___x_412_ = trjitt_token_uint8_dec_eq(v_native_350_, v___x_404_);
v___x_413_ = 105ULL;
if (v___x_412_ == 0)
{
v___y_379_ = v___x_409_;
v___y_380_ = v___x_413_;
v___y_381_ = v___x_410_;
goto v___jp_378_;
}
else
{
uint64_t v___x_414_; 
v___x_414_ = 7ULL;
v___y_379_ = v___x_409_;
v___y_380_ = v___x_413_;
v___y_381_ = v___x_414_;
goto v___jp_378_;
}
}
else
{
uint64_t v___x_415_; 
v___x_415_ = 122ULL;
v___y_374_ = v___x_409_;
v___y_375_ = v___x_415_;
goto v___jp_373_;
}
}
}
}
}
}
}
}
}
}
}
}
}
}

#endif
