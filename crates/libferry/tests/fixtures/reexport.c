#ifdef BUILD_TARGET
int target_function(void) { return 42; }
#else
int first_function(void) { return 1; }
int other_function(void) { return 2; }
#endif
