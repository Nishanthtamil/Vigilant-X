struct view { int *p; int n; };
int at(int i);
int at_shared(void);
int read_view(const struct view *v, int i);
extern int shared;
extern int *const to_hidden;
void set_hidden(int v);
