extern void qcfw_post_hvcall_99(uint64_t *spu_obj, uint64_t *spu_args);

extern void qcfw_patch_ps3swu(process_t process);

extern void qcfw_lv1_cfw_peek(uint64_t addr, uint64_t* outVal);
extern void qcfw_lv1_cfw_poke(uint64_t addr, uint64_t val);

extern void qcfw_init();
