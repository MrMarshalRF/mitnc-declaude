#include "mitnc.h"
#include <stdio.h>
int main(void) {
    int32_t result = mitnc_check_local(0);
    puts(mitnc_last_decision_json());
    return result == 0 ? 0 : (result == 77 ? 77 : 1);
}

