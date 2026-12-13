/* llm.h - spam/ham classification with a local GGUF model (llama.cpp).
 *
 * The context owns the model, the inference context and fixed scratch
 * buffers; nothing is allocated per message by this code.  Mail text is
 * tokenised as plain text so it cannot inject chat-control tokens. */
#pragma once

#include <stdint.h>

#include "mime.h"

constexpr int LLM_N_CTX = 4096;

struct llama_model;
struct llama_context;
struct llama_sampler;
struct llama_vocab;

typedef enum { V_HAM, V_SPAM } Verdict;

typedef struct {
    struct llama_model         *model;
    struct llama_context       *ctx;
    struct llama_sampler       *smpl;
    const struct llama_vocab   *vocab;
    int32_t                     tok[LLM_N_CTX];
    char                        prompt[4096];
} Llm;

/* Loads the model.  E_MODEL on failure (reason on stderr from llama.cpp). */
int llm_init(Llm *l, const char *model_path, int threads);
void llm_free(Llm *l);

/* Classifies one message.  Unexpected model output yields V_HAM: we never move
 * mail on doubt.  E_MODEL if the prompt does not fit or inference fails. */
int llm_classify(Llm *l, const Mail *m, Verdict *out);
