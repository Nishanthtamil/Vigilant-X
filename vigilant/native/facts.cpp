// vigilant-facts — AST facts for one translation unit, as JSON on stdout.
//
// Usage: vigilant-facts -p <dir with compile_commands.json> --root <repo> <file>
//
// For every function defined under --root (outside system headers) it emits:
//   * a SHA-256 of the function's normalised AST (no source locations, no
//     pointers), so moving code or editing comments keeps the hash stable;
//   * its call sites (direct, virtual, indirect) and overridden methods, for
//     the call graph (class-hierarchy analysis is done in Python);
//   * its check sites: the places an obligation must be discharged.
//
// Everything here is read off Clang's AST: no text matching of C/C++ source
// (CLAUDE.md rule 3). Output order is the AST traversal order, which is
// deterministic for a given compile command (rule 6).

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/Expr.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/RecordLayout.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/Stmt.h"
#include "clang/AST/StmtCXX.h"
#include "clang/Basic/Diagnostic.h"
#include "clang/Basic/FileManager.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Index/USRGeneration.h"
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/ArgumentsAdjusters.h"
#include "clang/Tooling/CompilationDatabase.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/raw_ostream.h"

#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace clang;
namespace json = llvm::json;

static const char *const kSchema = "vigilant-facts/10";

static llvm::cl::OptionCategory Category("vigilant-facts");
static llvm::cl::opt<std::string> BuildPath("p", llvm::cl::desc("Directory holding compile_commands.json"),
                                            llvm::cl::Required, llvm::cl::cat(Category));
static llvm::cl::opt<std::string> RootDir("root", llvm::cl::desc("Repository root; only functions under it are emitted"),
                                          llvm::cl::Required, llvm::cl::cat(Category));
static llvm::cl::opt<std::string> DumpNormalized(
    "dump-normalized", llvm::cl::desc("Debug: print the normalised form of this function to stderr"),
    llvm::cl::cat(Category));
static llvm::cl::opt<std::string> SourceFile(llvm::cl::Positional, llvm::cl::desc("<source file>"),
                                             llvm::cl::Required, llvm::cl::cat(Category));

// ─────────────────────────────────────────────────────────────────────────────
// Small helpers
// ─────────────────────────────────────────────────────────────────────────────

// "dir/file.c|" for a declaration with internal linkage under the root, else "".
static std::string filePrefix(const NamedDecl *D) {
  if (D->isExternallyVisible()) return "";
  const Decl *Def = D->getCanonicalDecl();
  if (const auto *FD = dyn_cast<FunctionDecl>(D)) {
    if (const FunctionDecl *Body = FD->getDefinition()) Def = Body;
  }
  SourceManager &SM = D->getASTContext().getSourceManager();
  OptionalFileEntryRef FE =
      SM.getFileEntryRefForID(SM.getFileID(SM.getExpansionLoc(Def->getLocation())));
  if (!FE) return "";
  llvm::SmallString<256> P(FE->getName());
  SM.getFileManager().makeAbsolutePath(P);
  llvm::sys::path::remove_dots(P, /*remove_dot_dot=*/true);
  StringRef Name(P);
  if (!Name.consume_front(RootDir) || !Name.consume_front("/")) return "";
  return (Name + "|").str();
}

// Clang's USR of a file-local name holds only the base name of its file, so
// `static pick` in x/util.c and in y/util.c would be one function. The path
// relative to the root is put in front of those.
static std::string usrOf(const Decl *D) {
  llvm::SmallString<128> Buf;
  if (!D || index::generateUSRForDecl(D, Buf)) return "";
  const auto *ND = dyn_cast<NamedDecl>(D);
  return (ND ? filePrefix(ND) : "") + std::string(Buf);
}

// libc functions whose arguments must point to valid buffers. Matched on the
// declaration Clang resolved the call to, not on source text.
static bool isLibcBufferFunction(StringRef N) {
  static const llvm::StringSet<> Names = {
      "memcpy",  "memmove", "memset",  "memcmp",  "memchr",  "strcpy",  "strncpy",
      "strcat",  "strncat", "strlen",  "strcmp",  "strncmp", "strchr",  "strrchr",
      "strstr",  "strdup",  "strndup", "wcscpy",  "wcsncpy", "wcscat",  "wcsncat",
      "wcslen",  "wcscmp",  "wcsncmp", "wmemcpy", "wmemmove", "wmemset", "sprintf",
      "snprintf", "vsprintf", "vsnprintf", "fgets",  "fread",   "fwrite",  "read",
      "recv",    "write",   "send",    "gets",    "sscanf",  "fscanf",  "scanf",
      "swscanf", "swprintf", "atoi",   "atof",    "strtod",  "strtof",  "strtol",
      "strtoul", "strcspn", "strspn",  "strpbrk", "strcasecmp", "wcschr", "fopen",
      "fclose",  "open",    "inet_addr", "accept", "bind",   "connect", "time",    "perror",
      "unlink"};
  return Names.contains(N);
}

// abs(INT_MIN) is not representable: undefined, and reported by UBSan.
static bool isAbsFunction(StringRef N) {
  N.consume_front("__builtin_");
  return N == "abs" || N == "labs" || N == "llabs" || N == "imaxabs";
}

// Output functions that read the strings passed to them.
static bool isPrintFunction(StringRef N) {
  static const llvm::StringSet<> Names = {"printf", "fprintf", "puts",   "fputs",
                                          "wprintf", "fwprintf", "fputws"};
  return Names.contains(N);
}

// Whether a call prints with a format that may store through a pointer (%n):
// any format that is not a literal, or a literal containing %n.
static bool formatMayWrite(StringRef N, const CallExpr *CE) {
  unsigned Index = N == "printf" || N == "wprintf" ? 0 : N == "fprintf" || N == "fwprintf" ? 1 : ~0u;
  if (Index >= CE->getNumArgs()) return false;
  const auto *SL = dyn_cast<StringLiteral>(CE->getArg(Index)->IgnoreParenImpCasts());
  if (!SL) return true;
  bool InConversion = false;
  for (unsigned I = 0; I < SL->getLength(); ++I) {
    uint32_t C = SL->getCodeUnit(I);
    if (!InConversion) InConversion = C == '%';
    else if (C == 'n') return true;
    else if (C == '%' || (C < 128 && isalpha(static_cast<int>(C)) && !strchr("hljztLq", static_cast<int>(C))))
      InConversion = false;
  }
  return false;
}

// A character pointer that is not a literal: `%s` data, or the whole argument.
static bool isStringArgument(const Expr *E) {
  E = E->IgnoreParenImpCasts();
  if (isa<StringLiteral>(E)) return false;
  QualType T = E->getType();
  if (const auto *AT = T->getAsArrayTypeUnsafe()) T = AT->getElementType();
  else if (T->isPointerType()) T = T->getPointeeType();
  else return false;
  return T->isAnyCharacterType() || T->isWideCharType() ||
         T->isSpecificBuiltinType(BuiltinType::Int);   // C's wchar_t
}

// Type spelling that does not depend on where the code is checked out: by
// default Clang names anonymous structs/unions "(unnamed at /abs/path:L:C)".
static PrintingPolicy stablePolicy(const ASTContext &Ctx) {
  PrintingPolicy P(Ctx.getLangOpts());
  P.AnonymousTagLocations = false;
  return P;
}

static std::string typeString(const ASTContext &Ctx, QualType T) {
  return T.getCanonicalType().getAsString(stablePolicy(Ctx));
}

// `T __vx_p<I>` for a harness local of the parameter's (decayed) type, or ""
// when that cannot be written at the end of the translation unit.
static std::string paramDecl(const ASTContext &Ctx, const ParmVarDecl *P, unsigned I) {
  QualType T = P->getType().getUnqualifiedType();
  if (T->isReferenceType()) return "";
  std::string S;
  llvm::raw_string_ostream OS(S);
  T.print(OS, stablePolicy(Ctx), "__vx_p" + std::to_string(I));
  OS.flush();
  for (const char *Bad : {"(unnamed", "(anonymous", "(lambda"})
    if (S.find(Bad) != std::string::npos) return "";
  return S;
}

static std::string qualName(const NamedDecl *D) {
  std::string S;
  llvm::raw_string_ostream OS(S);
  D->printQualifiedName(OS, stablePolicy(D->getASTContext()));
  return OS.str();
}

static bool isAssertFailure(StringRef N) {
  return N == "__assert_fail" || N == "__assert_rtn" || N == "_assert" || N == "__assert" ||
         N == "__assert2" || N == "__assert_perror_fail";
}

// A C library function: declared at file scope (or in namespace std) with C
// linkage-compatible naming. Used only to classify calls to free/memcpy/...
static std::optional<StringRef> libcName(const FunctionDecl *FD) {
  if (!FD || !FD->getIdentifier()) return std::nullopt;
  const DeclContext *DC = FD->getDeclContext()->getRedeclContext();
  if (DC->isTranslationUnit() || DC->isStdNamespace() || FD->isExternC()) return FD->getName();
  return std::nullopt;
}

// ─────────────────────────────────────────────────────────────────────────────
// Normalised-AST hash
// ─────────────────────────────────────────────────────────────────────────────

// Serialises a function into a location-free, pointer-free byte string.
// Records reached through types contribute their field layout once, so a
// struct layout change changes the hash of every function using it.
class Normalizer {
public:
  explicit Normalizer(ASTContext &Ctx) : Ctx(Ctx) {}

  void addFunction(const FunctionDecl *FD) {
    put("function");
    put(qualName(FD));
    addType(FD->getType());
    for (const ParmVarDecl *P : FD->parameters()) {
      put("param");
      put(P->getName());
      addType(P->getType());
    }
    if (const auto *Ctor = dyn_cast<CXXConstructorDecl>(FD)) {
      for (const CXXCtorInitializer *I : Ctor->inits()) {
        if (!I->isWritten()) continue;
        put("init");
        if (const FieldDecl *F = I->getMember()) put(F->getName());
        else if (I->isBaseInitializer()) addType(QualType(I->getBaseClass(), 0));
        addStmt(I->getInit());
      }
    }
    addStmt(FD->getBody());
  }

  void addGlobal(const VarDecl *VD) {
    addDeclRef(VD);
    addStmt(VD->getInit());
  }

  void addInitializer(const Expr *E) {
    put("initializer");
    addStmt(E);
  }

  const std::string &text() const { return Buf; }

  std::string digest() const {
    auto H = llvm::SHA256::hash(llvm::ArrayRef<uint8_t>(
        reinterpret_cast<const uint8_t *>(Buf.data()), Buf.size()));
    return llvm::toHex(H, /*LowerCase=*/true);
  }

private:
  ASTContext &Ctx;
  std::string Buf;
  llvm::SmallPtrSet<const RecordDecl *, 16> SeenRecords;

  void put(StringRef S) {
    Buf += std::to_string(S.size());
    Buf += ':';
    Buf.append(S.data(), S.size());
  }

  void addType(QualType T) {
    if (T.isNull()) {
      put("<null-type>");
      return;
    }
    QualType C = T.getCanonicalType();
    put(typeString(Ctx, C));
    // Find the record under pointers/arrays/references.
    const Type *Ty = C.getTypePtr();
    while (true) {
      if (const auto *P = Ty->getAs<PointerType>()) Ty = P->getPointeeType().getCanonicalType().getTypePtr();
      else if (const auto *R = Ty->getAs<ReferenceType>()) Ty = R->getPointeeType().getCanonicalType().getTypePtr();
      else if (const auto *A = Ty->getAsArrayTypeUnsafe()) Ty = A->getElementType().getCanonicalType().getTypePtr();
      else break;
    }
    if (const RecordDecl *RD = Ty->getAsRecordDecl()) addRecord(RD);
  }

  void addRecord(const RecordDecl *RD) {
    const RecordDecl *Def = RD->getDefinition();
    if (!Def || Def->isInvalidDecl() || !SeenRecords.insert(Def).second) return;
    put("record");
    put(qualName(Def));
    if (Def->isDependentType()) return;
    const ASTRecordLayout &L = Ctx.getASTRecordLayout(Def);
    put(std::to_string(L.getSize().getQuantity()));
    unsigned Idx = 0;
    for (const FieldDecl *F : Def->fields()) {
      put(F->getName());
      put(std::to_string(L.getFieldOffset(Idx++)));
      addType(F->getType());
    }
  }

  void addDeclRef(const ValueDecl *D) {
    if (!D) {
      put("<null-decl>");
      return;
    }
    put(D->getDeclKindName());
    if (const auto *EC = dyn_cast<EnumConstantDecl>(D)) {
      llvm::SmallString<32> S;
      EC->getInitVal().toString(S, 10);
      put(S);
      return;
    }
    put(qualName(D));
    addType(D->getType());
  }

  void addLocalDecl(const Decl *D) {
    put(D->getDeclKindName());
    if (const auto *VD = dyn_cast<VarDecl>(D)) {
      put(VD->getName());
      put(std::to_string(static_cast<int>(VD->getStorageClass())));
      addType(VD->getType());
      put(VD->hasInit() ? "has-init" : "no-init");
    } else if (const auto *ND = dyn_cast<NamedDecl>(D)) {
      put(qualName(ND));
    }
  }

  void addStmt(const Stmt *S) {
    if (!S) {
      put("<null>");
      return;
    }
    put(S->getStmtClassName());
    if (const auto *E = dyn_cast<Expr>(S)) addType(E->getType());

    if (const auto *BO = dyn_cast<BinaryOperator>(S)) {
      put(BO->getOpcodeStr());
    } else if (const auto *UO = dyn_cast<UnaryOperator>(S)) {
      put(UnaryOperator::getOpcodeStr(UO->getOpcode()));
    } else if (const auto *IL = dyn_cast<IntegerLiteral>(S)) {
      llvm::SmallString<32> V;
      IL->getValue().toString(V, 10, /*Signed=*/false);
      put(V);
    } else if (const auto *FL = dyn_cast<FloatingLiteral>(S)) {
      llvm::SmallString<32> V;
      FL->getValue().toString(V);
      put(V);
    } else if (const auto *CL = dyn_cast<CharacterLiteral>(S)) {
      put(std::to_string(CL->getValue()));
    } else if (const auto *SL = dyn_cast<StringLiteral>(S)) {
      put(SL->getBytes());
    } else if (const auto *BL = dyn_cast<CXXBoolLiteralExpr>(S)) {
      put(BL->getValue() ? "true" : "false");
    } else if (const auto *DR = dyn_cast<DeclRefExpr>(S)) {
      addDeclRef(DR->getDecl());
    } else if (const auto *ME = dyn_cast<MemberExpr>(S)) {
      put(ME->isArrow() ? "->" : ".");
      addDeclRef(ME->getMemberDecl());
    } else if (const auto *CE = dyn_cast<CastExpr>(S)) {
      put(CE->getCastKindName());
    } else if (const auto *DS = dyn_cast<DeclStmt>(S)) {
      for (const Decl *D : DS->decls()) addLocalDecl(D);
    } else if (const auto *UE = dyn_cast<UnaryExprOrTypeTraitExpr>(S)) {
      put(std::to_string(static_cast<int>(UE->getKind())));
      if (UE->isArgumentType()) addType(UE->getArgumentType());
    } else if (const auto *LS = dyn_cast<LabelStmt>(S)) {
      put(LS->getName());
    } else if (const auto *GS = dyn_cast<GotoStmt>(S)) {
      put(GS->getLabel()->getName());
    } else if (const auto *CX = dyn_cast<CXXConstructExpr>(S)) {
      addDeclRef(CX->getConstructor());
    } else if (const auto *NE = dyn_cast<CXXNewExpr>(S)) {
      put(NE->isArray() ? "new[]" : "new");
      addType(NE->getAllocatedType());
    } else if (const auto *DE = dyn_cast<CXXDeleteExpr>(S)) {
      put(DE->isArrayForm() ? "delete[]" : "delete");
    } else if (const auto *AS = dyn_cast<GCCAsmStmt>(S)) {
      put(AS->getAsmString()->getBytes());
    }

    put("(");
    for (const Stmt *Child : S->children()) addStmt(Child);
    put(")");
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// Per-TU output model
// ─────────────────────────────────────────────────────────────────────────────

struct Loc {
  std::string File;
  unsigned Line = 0;
  unsigned Col = 0;
};

// A function named somewhere other than as the callee of a call.
struct FunctionRef {
  std::string Usr, Name, Signature;
};

struct CallFact {
  std::string Kind;  // direct | virtual | indirect
  std::string CalleeUsr;
  std::string CalleeName;
  std::string CalleeType;
  Loc At;
  // Indirect calls only. "record.field" if the pointer is read from a field.
  std::string Through;
  // Where that is written, as offsets in a file: [CalleeBegin, ArgsBegin) is the
  // callee with the "(" after it, [FieldBegin, FieldEnd) the field access in it.
  // Only CalleeBegin is set if that is not in one piece, and not a field access.
  // TextFile "" = not in a project file.
  std::string TextFile;
  unsigned CalleeBegin = 0, ArgsBegin = 0, FieldBegin = 0, FieldEnd = 0;
  // Every function the pointer can be, if it is read from a const global that
  // this unit initialises.
  std::vector<FunctionRef> Table;
};

struct SiteFact {
  std::string Kind;    // ObligationKind value (see vigilant/models.py)
  std::string Detail;  // what construct produced it: "subscript", "deref", "add", "free", ...
  Loc At;
  // Lines of the statement it belongs to (see StatementLines); 0 = not known.
  unsigned StmtBegin = 0, StmtEnd = 0;
  bool InnerArray = false;  // see VisitArraySubscriptExpr
};

struct GlobalFact {
  std::string Usr, Name, Type;
  // Of the initialiser; "" = defined without one, "extern" = not defined here.
  std::string InitHash;
  bool IsConst = false;
  bool HoldsPointer = true;  // its type contains a pointer, or may
};

struct FunctionFact {
  std::string Usr, Name, Signature, AstHash;
  Loc Begin;
  unsigned EndLine = 0;
  bool ExternallyVisible = false, IsMethod = false, IsVirtual = false, IsMain = false;
  std::vector<std::string> Overrides;
  std::vector<std::string> Features;  // constructs engines may not support (inline-asm, ...)
  std::vector<CallFact> Calls;
  std::vector<SiteFact> Sites;
  std::vector<GlobalFact> Globals;  // file-scope/namespace/static-member variables used, first-seen order
  // One declaration per parameter, naming it __vx_p<i>, for a harness that is
  // appended to the same translation unit. "" = no harness can declare it
  // (reference, or a type with no name in scope).
  std::vector<std::string> ParamDecls;
  bool IsVariadic = false;
};

// ─────────────────────────────────────────────────────────────────────────────
// Locations and the project filter
// ─────────────────────────────────────────────────────────────────────────────

class Locator {
public:
  Locator(SourceManager &SM, FileManager &FM, std::string Root) : SM(SM), FM(FM), Root(std::move(Root)) {}

  Loc at(SourceLocation L) {
    Loc Out;
    if (L.isInvalid()) return Out;
    SourceLocation E = SM.getExpansionLoc(L);
    PresumedLoc P = SM.getPresumedLoc(E, /*UseLineDirectives=*/false);
    if (P.isInvalid()) return Out;
    Out.File = fileName(SM.getFileID(E));
    Out.Line = P.getLine();
    Out.Col = P.getColumn();
    return Out;
  }

  // True when the expansion location is in a file under the repository root
  // and not in a system header.
  bool inProject(SourceLocation L) {
    if (L.isInvalid()) return false;
    SourceLocation E = SM.getExpansionLoc(L);
    if (SM.isInSystemHeader(E)) return false;
    FileID F = SM.getFileID(E);
    auto It = InProject.find(F);
    if (It != InProject.end()) return It->second;
    std::string Name = fileName(F);
    bool Ok = !Name.empty() && StringRef(Name).starts_with(Root + "/");
    InProject[F] = Ok;
    return Ok;
  }

  // Path of a file under the root, or "".
  std::string projectFile(FileID F) {
    std::string Name = fileName(F);
    return StringRef(Name).starts_with(Root + "/") ? Name : "";
  }

private:
  SourceManager &SM;
  FileManager &FM;
  std::string Root;
  llvm::DenseMap<FileID, std::string> Names;
  llvm::DenseMap<FileID, bool> InProject;

  std::string fileName(FileID F) {
    auto It = Names.find(F);
    if (It != Names.end()) return It->second;
    std::string Result;
    if (OptionalFileEntryRef FE = SM.getFileEntryRefForID(F)) {
      llvm::SmallString<256> P(FE->getName());
      FM.makeAbsolutePath(P);
      llvm::sys::path::remove_dots(P, /*remove_dot_dot=*/true);
      llvm::SmallString<256> Real;
      if (!llvm::sys::fs::real_path(P, Real)) Result = std::string(Real);
      else Result = std::string(P);
    }
    Names[F] = Result;
    return Result;
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// Statement lines
// ─────────────────────────────────────────────────────────────────────────────

// The lines of the statement each expression belongs to. ESBMC reports a check
// somewhere in that range: usually on its first line, sometimes on that of a
// subexpression (measured 2026-12-25; tests/data/soundness/lines.c). So:
//   * a loop's condition and increment belong to the whole loop, those of `if`
//     and `switch` to the lines up to the end of the condition;
//   * a label or `case` belongs to the statement after it;
//   * a statement expression is part of the statement around it;
//   * in a macro, the range is that of the whole expansion.
class StatementLines {
public:
  struct Range {
    std::string File;
    unsigned Begin = 0, End = 0;
  };

  StatementLines(SourceManager &SM, Locator &Locs) : SM(SM), Locs(Locs) {}

  void addBody(const Stmt *S) { walk(S, Range(), false); }
  Range of(const Stmt *S) const { return Lines.lookup(S); }

private:
  SourceManager &SM;
  Locator &Locs;
  llvm::DenseMap<const Stmt *, Range> Lines;

  Range range(SourceLocation B, SourceLocation E) {
    Range R;
    if (B.isInvalid() || E.isInvalid()) return R;
    Loc First = Locs.at(B), Last = Locs.at(SM.getExpansionRange(E).getEnd());
    if (First.File != Last.File || !First.Line || Last.Line < First.Line) return R;
    R.File = First.File;
    R.Begin = First.Line;
    R.End = Last.Line;
    return R;
  }

  static bool isStatementOf(const Stmt *Parent, const Stmt *Child) {
    if (isa<CompoundStmt>(Parent)) return true;
    if (const auto *S = dyn_cast<IfStmt>(Parent)) return Child == S->getThen() || Child == S->getElse();
    if (const auto *S = dyn_cast<SwitchStmt>(Parent)) return Child == S->getBody();
    if (const auto *S = dyn_cast<WhileStmt>(Parent)) return Child == S->getBody();
    if (const auto *S = dyn_cast<DoStmt>(Parent)) return Child == S->getBody();
    if (const auto *S = dyn_cast<ForStmt>(Parent)) return Child == S->getBody();
    return false;
  }

  Range own(const Stmt *S) {
    SourceLocation End = S->getEndLoc();
    if (const auto *If = dyn_cast<IfStmt>(S)) End = If->getCond()->getEndLoc();
    if (const auto *Sw = dyn_cast<SwitchStmt>(S)) End = Sw->getCond()->getEndLoc();
    return range(S->getBeginLoc(), End);
  }

  void walk(const Stmt *S, Range Cur, bool InExpr) {
    if (!S) return;
    Lines[S] = Cur;
    InExpr |= isa<StmtExpr>(S);
    for (const Stmt *C : S->children())
      if (C) walk(C, !InExpr && isStatementOf(S, C) ? own(C) : Cur, InExpr);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// Body visitor: calls and check sites of one function
// ─────────────────────────────────────────────────────────────────────────────

class BodyVisitor : public RecursiveASTVisitor<BodyVisitor> {
  using Base = RecursiveASTVisitor<BodyVisitor>;

public:
  BodyVisitor(ASTContext &Ctx, Locator &Locs, FunctionFact &Out)
      : Ctx(Ctx), Locs(Locs), Out(Out), Statements(Ctx.getSourceManager(), Locs) {}

  void addBody(Stmt *S) {
    Statements.addBody(S);
    TraverseStmt(S);
  }

  // Runs before the more specific Visit functions of the same node.
  bool VisitStmt(Stmt *S) {
    Current = Statements.of(S);
    return true;
  }

  // Unevaluated operands do not execute: no sites inside them.
  bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr *E, DataRecursionQueue *Q = nullptr) {
    if (E->isArgumentType() && E->getArgumentType()->isVariablyModifiedType())
      return Base::TraverseUnaryExprOrTypeTraitExpr(E, Q);
    return true;
  }
  bool TraverseCXXNoexceptExpr(CXXNoexceptExpr *, DataRecursionQueue * = nullptr) { return true; }
  bool TraverseCXXTypeidExpr(CXXTypeidExpr *E, DataRecursionQueue *Q = nullptr) {
    return E->isPotentiallyEvaluated() ? Base::TraverseCXXTypeidExpr(E, Q) : true;
  }
  bool TraverseDecltypeTypeLoc(DecltypeTypeLoc) { return true; }
  bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc) { return true; }
  bool TraverseStaticAssertDecl(StaticAssertDecl *) { return true; }
  // Local classes' methods are functions of their own (FactsVisitor emits them).
  bool TraverseCXXRecordDecl(CXXRecordDecl *RD) { return RD->isLambda() ? Base::TraverseCXXRecordDecl(RD) : true; }
  bool TraverseFunctionDecl(FunctionDecl *) { return true; }

  // ── features ──
  bool VisitVarDecl(VarDecl *VD) {
    // Calls a function at scope exit with no CallExpr in the AST.
    if (VD->hasAttr<CleanupAttr>()) addFeature("cleanup-attribute");
    return true;
  }

  bool VisitVAArgExpr(VAArgExpr *) {
    addFeature("va-arg");
    return true;
  }

  bool VisitAsmStmt(AsmStmt *S) {
    addFeature("inline-asm");
    return true;
  }

  static bool hasComma(const Stmt *S) {
    if (!S) return false;
    if (const auto *BO = dyn_cast<BinaryOperator>(S); BO && BO->getOpcode() == BO_Comma) return true;
    return llvm::any_of(S->children(), hasComma);
  }

  // ── calls ──
  bool VisitCallExpr(CallExpr *CE) {
    // ESBMC 8.8.0 drops such a call; see tests/data/soundness/callee.c.
    if (hasComma(CE->getCallee())) addFeature("comma-callee");
    const FunctionDecl *FD = CE->getDirectCallee();
    if (!FD) {
      if (isa<CXXPseudoDestructorExpr>(CE->getCallee()->IgnoreParens())) return true;
      CallFact C;
      C.Kind = "indirect";
      // The function type called through, in the same spelling as a
      // function's "signature", so Python can match address-taken functions.
      QualType T = CE->getCallee()->getType().getCanonicalType();
      if (const auto *PT = T->getAs<PointerType>()) T = PT->getPointeeType().getCanonicalType();
      C.CalleeType = typeString(Ctx, T);
      describePointer(CE->getCallee(), C);
      C.At = Locs.at(CE->getBeginLoc());
      Out.Calls.push_back(std::move(C));
      return true;
    }
    CallFact C;
    C.Kind = "direct";
    if (const auto *MD = dyn_cast<CXXMethodDecl>(FD)) {
      if (MD->isVirtual()) {
        const Expr *Callee = CE->getCallee()->IgnoreParens();
        const auto *ME = dyn_cast<MemberExpr>(Callee);
        if (!ME || !ME->hasQualifier()) C.Kind = "virtual";
      }
    }
    C.CalleeUsr = usrOf(FD);
    C.CalleeName = qualName(FD);
    C.At = Locs.at(CE->getBeginLoc());
    Out.Calls.push_back(std::move(C));

    if (auto N = libcName(FD)) {
      if (*N == "free" || *N == "realloc" || *N == "cfree") {
        if (CE->getNumArgs() >= 1 && !isNullPointer(CE->getArg(0))) {
          addSite("double-free", *N, CE->getBeginLoc());
          addSite("mismatched-dealloc", *N, CE->getBeginLoc());
        }
      } else if (isLibcBufferFunction(*N)) {
        addSite("out-of-bounds", ("call:" + *N).str(), CE->getBeginLoc());
        addSite("null-deref", ("call:" + *N).str(), CE->getBeginLoc());
        addSite("use-after-free", ("call:" + *N).str(), CE->getBeginLoc());
      } else if (isPrintFunction(*N)) {
        if (formatMayWrite(*N, CE)) addFeature("format-may-write");
        if (llvm::any_of(CE->arguments(), isStringArgument)) {
          addSite("out-of-bounds", ("call:" + *N).str(), CE->getBeginLoc());
          addSite("use-after-free", ("call:" + *N).str(), CE->getBeginLoc());
        }
      } else if (isAbsFunction(*N)) {
        addSite("signed-overflow", ("call:" + *N).str(), CE->getBeginLoc());
      } else if (isAssertFailure(*N)) {
        addSite("contract", "assert", CE->getBeginLoc());
      }
    }
    return true;
  }

  bool VisitCXXConstructExpr(CXXConstructExpr *CE) {
    const CXXConstructorDecl *Ctor = CE->getConstructor();
    if (!Ctor || Ctor->isTrivial()) return true;
    CallFact C;
    C.Kind = "direct";
    C.CalleeUsr = usrOf(Ctor);
    C.CalleeName = qualName(Ctor);
    C.At = Locs.at(CE->getBeginLoc());
    Out.Calls.push_back(std::move(C));
    return true;
  }

  bool VisitCXXNewExpr(CXXNewExpr *NE) {
    if (const FunctionDecl *Op = NE->getOperatorNew()) addCall(Op, NE->getBeginLoc());
    return true;
  }

  bool VisitCXXDeleteExpr(CXXDeleteExpr *DE) {
    const Expr *Arg = DE->getArgument();
    if (const CXXRecordDecl *RD = DE->getDestroyedType()->getAsCXXRecordDecl()) {
      if (RD->hasDefinition()) {
        if (const CXXDestructorDecl *Dtor = RD->getDestructor()) {
          if (!Dtor->isTrivial()) {
            CallFact C;
            C.Kind = Dtor->isVirtual() ? "virtual" : "direct";
            C.CalleeUsr = usrOf(Dtor);
            C.CalleeName = qualName(Dtor);
            C.At = Locs.at(DE->getBeginLoc());
            Out.Calls.push_back(std::move(C));
          }
        }
      }
    }
    if (const FunctionDecl *Op = DE->getOperatorDelete()) addCall(Op, DE->getBeginLoc());
    if (!isNullPointer(Arg)) {
      StringRef Form = DE->isArrayForm() ? "delete[]" : "delete";
      addSite("double-free", Form, DE->getBeginLoc());
      addSite("mismatched-dealloc", Form, DE->getBeginLoc());
    }
    return true;
  }

  // ── memory accesses ──
  bool VisitUnaryOperator(UnaryOperator *UO) {
    switch (UO->getOpcode()) {
    case UO_AddrOf:
      AddressOnly.insert(UO->getSubExpr()->IgnoreParens());
      return true;
    case UO_Deref: {
      if (AddressOnly.count(UO)) return true;
      QualType T = UO->getSubExpr()->getType();
      if (T->isFunctionPointerType() || T->isFunctionType()) return true;
      addPointerAccess("deref", UO->getOperatorLoc());
      return true;
    }
    case UO_Minus:
      if (UO->getType()->isSignedIntegerType()) addSite("signed-overflow", "neg", UO->getOperatorLoc());
      return true;
    case UO_PreInc:
    case UO_PostInc:
    case UO_PreDec:
    case UO_PostDec: {
      QualType T = UO->getSubExpr()->getType();
      // Promoted types (char, short) wrap through an implementation-defined
      // conversion, which is not undefined behaviour.
      if (T->isSignedIntegerType() && !Ctx.isPromotableIntegerType(T))
        addSite("signed-overflow", UO->isIncrementOp() ? "inc" : "dec", UO->getOperatorLoc());
      return true;
    }
    default:
      return true;
    }
  }

  bool VisitArraySubscriptExpr(ArraySubscriptExpr *AE) {
    // The index of an array inside a larger object can leave the array and stay
    // in the object: p.b[20], or m[0][9]. It can also make up for an outer one:
    // m[4][-1]. A tool that knows whole objects only sees no violation there.
    bool Inner = InnerSubscripts.count(AE) || (isInnerArray(AE) && !hasFittingIndex(AE));
    if (Inner) markOuterSubscripts(AE);
    if (AddressOnly.count(AE)) return true;
    const Expr *BaseE = AE->getBase();
    if (BaseE->getType()->isVectorType()) return true;
    bool IsArray = BaseE->IgnoreParenImpCasts()->getType()->isArrayType();
    addSite("out-of-bounds", "subscript", AE->getExprLoc(), Inner);
    if (!IsArray) {
      addSite("null-deref", "subscript", AE->getExprLoc());
      addSite("use-after-free", "subscript", AE->getExprLoc());
    }
    return true;
  }

  bool VisitMemberExpr(MemberExpr *ME) {
    if (!ME->isArrow() || AddressOnly.count(ME)) return true;
    if (isa<CXXThisExpr>(ME->getBase()->IgnoreParenImpCasts())) return true;
    addPointerAccess("arrow", ME->getOperatorLoc());
    return true;
  }

  // ── arithmetic ──
  bool VisitBinaryOperator(BinaryOperator *BO) {
    QualType T = BO->getType();
    if (const auto *CAO = dyn_cast<CompoundAssignOperator>(BO)) T = CAO->getComputationResultType();
    BinaryOperatorKind Op = BO->getOpcode();
    if (BO->isCompoundAssignmentOp()) Op = BinaryOperator::getOpForCompoundAssignment(Op);
    SourceLocation L = BO->getOperatorLoc();
    StringRef Name = BinaryOperator::getOpcodeStr(Op);
    switch (Op) {
    case BO_Add:
    case BO_Sub:
    case BO_Mul:
      if (T->isSignedIntegerType()) addSite("signed-overflow", Name, L);
      break;
    case BO_Div:
    case BO_Rem:
      if (T->isIntegerType()) {
        addSite("div-by-zero", Name, L);
        if (T->isSignedIntegerType()) addSite("signed-overflow", Name, L);
      }
      break;
    case BO_Shl:
    case BO_Shr:
      if (T->isIntegerType()) addSite("invalid-shift", Name, L);
      break;
    default:
      break;
    }
    return true;
  }

  // ── globals the function uses (a harness must give them arbitrary values) ──
  bool VisitDeclRefExpr(DeclRefExpr *DR) {
    const auto *VD = dyn_cast<VarDecl>(DR->getDecl());
    if (!VD || !VD->hasGlobalStorage()) return true;
    bool IsConst = VD->getType().isConstQualified();
    if (VD->isStaticLocal()) {
      // Persists across calls but no harness can reach it.
      if (!IsConst) addFeature("mutable-static-local");
      return true;
    }
    addGlobal(VD);
    return true;
  }

  // Also adds what the initialiser refers to: through `int *const p = &x` a
  // function reads x without naming it.
  void addGlobal(const VarDecl *VD) {
    std::string U = usrOf(VD);
    if (U.empty() || !SeenGlobals.insert(U).second) return;
    const Expr *Init = VD->getAnyInitializer();
    GlobalFact G;
    G.Usr = U;
    G.Name = qualName(VD);
    G.Type = typeString(Ctx, VD->getType());
    G.IsConst = VD->getType().isConstQualified();
    G.HoldsPointer = holdsPointer(VD->getType());
    if (Init) {
      Normalizer N(Ctx);
      N.addInitializer(Init);
      G.InitHash = N.digest();
    } else if (VD->hasDefinition() == VarDecl::DeclarationOnly) {
      G.InitHash = "extern";
    }
    Out.Globals.push_back(std::move(G));
    if (Init) addGlobalsIn(Init);
  }

  void addGlobalsIn(const Stmt *S) {
    if (!S) return;
    if (const auto *DR = dyn_cast<DeclRefExpr>(S)) {
      const auto *VD = dyn_cast<VarDecl>(DR->getDecl());
      if (VD && VD->hasGlobalStorage() && !VD->isStaticLocal()) addGlobal(VD);
    }
    for (const Stmt *C : S->children()) addGlobalsIn(C);
  }

  // ── uninitialised reads ──
  bool VisitImplicitCastExpr(ImplicitCastExpr *IC) {
    if (IC->getCastKind() != CK_LValueToRValue) return true;
    const auto *DR = dyn_cast<DeclRefExpr>(IC->getSubExpr()->IgnoreParens());
    if (!DR) return true;
    const auto *VD = dyn_cast<VarDecl>(DR->getDecl());
    if (!VD || isa<ParmVarDecl>(VD) || !VD->hasLocalStorage() || VD->hasInit()) return true;
    addSite("uninit-read", VD->getName(), DR->getLocation());
    return true;
  }

private:
  ASTContext &Ctx;
  Locator &Locs;
  FunctionFact &Out;
  llvm::SmallPtrSet<const Expr *, 16> AddressOnly;
  llvm::SmallPtrSet<const Expr *, 16> InnerSubscripts;

  // Whether the subscript is into an array (not through a pointer) that is not
  // known to be a whole object. A flexible array member ends where its object does.
  static bool isInnerArray(const ArraySubscriptExpr *AE) {
    const Expr *B = AE->getBase()->IgnoreParenImpCasts();
    return B->getType()->isArrayType() && !B->getType()->isIncompleteArrayType() &&
           !isa<DeclRefExpr, StringLiteral, CompoundLiteralExpr, PredefinedExpr>(B);
  }

  bool hasFittingIndex(const ArraySubscriptExpr *AE) const {
    const auto *T = Ctx.getAsConstantArrayType(AE->getBase()->IgnoreParenImpCasts()->getType());
    Expr::EvalResult R;
    if (!T || AE->getIdx()->isValueDependent() || !AE->getIdx()->EvaluateAsInt(R, Ctx)) return false;
    const llvm::APSInt &I = R.Val.getInt();
    return !I.isNegative() && I.getActiveBits() <= 64 && T->getSize().ugt(I.getZExtValue());
  }

  // The subscripts that select the object AE's array is in. Visited after AE.
  void markOuterSubscripts(const ArraySubscriptExpr *AE) {
    for (const Expr *E = AE->getBase()->IgnoreParenImpCasts();;) {
      if (const auto *ME = dyn_cast<MemberExpr>(E)) {
        if (ME->isArrow()) return;
        E = ME->getBase()->IgnoreParenImpCasts();
      } else if (const auto *Outer = dyn_cast<ArraySubscriptExpr>(E)) {
        InnerSubscripts.insert(Outer);
        E = Outer->getBase()->IgnoreParenImpCasts();
        if (!E->getType()->isArrayType()) return;
      } else {
        return;
      }
    }
  }
  llvm::StringSet<> SeenGlobals;
  StatementLines Statements;
  StatementLines::Range Current;

  // Integers can hold an address too, but reading memory through one needs a
  // cast that engines treat as an arbitrary pointer.
  static bool holdsPointer(QualType T) {
    T = T.getCanonicalType();
    if (const auto *A = T->getAsArrayTypeUnsafe()) return holdsPointer(A->getElementType());
    if (T->isArithmeticType() || T->isEnumeralType()) return false;
    if (const RecordDecl *RD = T->getAsRecordDecl()) {
      const RecordDecl *Def = RD->getDefinition();
      if (!Def || isa<CXXRecordDecl>(Def)) return true;
      return llvm::any_of(Def->fields(), [](const FieldDecl *F) { return holdsPointer(F->getType()); });
    }
    return true;
  }

  bool isNullPointer(const Expr *E) const {
    return E->isNullPointerConstant(Ctx, Expr::NPC_ValueDependentIsNotNull) != Expr::NPCK_NotNull;
  }

  // Fills in Through, the text offsets and Table for an indirect call.
  void describePointer(const Expr *Callee, CallFact &C) {
    // Where the callee starts, for every indirect call: a macro may be used for
    // several pointers, and then its text is not only about one of them.
    SourceManager &SM = Ctx.getSourceManager();
    const SourceLocation Begin = SM.getSpellingLoc(Callee->getBeginLoc());
    if (Begin.isValid()) {
      C.TextFile = Locs.projectFile(SM.getFileID(Begin));
      C.CalleeBegin = SM.getFileOffset(Begin);
    }
    const Expr *E = Callee->IgnoreParenImpCasts();
    while (const auto *UO = dyn_cast<UnaryOperator>(E)) {
      if (UO->getOpcode() != UO_Deref) return;
      E = UO->getSubExpr()->IgnoreParenImpCasts();
    }
    if (const auto *ME = dyn_cast<MemberExpr>(E)) {
      if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
        const RecordDecl *RD = FD->getParent();
        const TypedefNameDecl *TD = RD->getTypedefNameForAnonDecl();
        std::string Record = TD ? TD->getNameAsString() : RD->getIdentifier() ? qualName(RD) : "";
        if (!Record.empty() && FD->getIdentifier()) {
          C.Through = Record + "." + FD->getNameAsString();
          locateText(Callee, ME, C);
        }
      }
    }
    // table[i].field, table[i] or record.field of a const global.
    while (true) {
      if (const auto *ME = dyn_cast<MemberExpr>(E); ME && !ME->isArrow()) E = ME->getBase();
      else if (const auto *AE = dyn_cast<ArraySubscriptExpr>(E);
               AE && AE->getBase()->IgnoreParenImpCasts()->getType()->isArrayType())
        E = AE->getBase();
      else break;
      E = E->IgnoreParenImpCasts();
    }
    const auto *DR = dyn_cast<DeclRefExpr>(E);
    const auto *VD = DR ? dyn_cast<VarDecl>(DR->getDecl()) : nullptr;
    if (!VD || !VD->hasGlobalStorage() || VD->isStaticLocal() || !VD->getType().isConstQualified() ||
        VD->getType().isVolatileQualified())
      return;
    if (const Expr *Init = VD->getAnyInitializer()) addFunctionsIn(Init, C.Table);
  }

  void addFunctionsIn(const Stmt *S, std::vector<FunctionRef> &Out) {
    if (!S) return;
    if (const auto *DR = dyn_cast<DeclRefExpr>(S))
      if (const auto *FD = dyn_cast<FunctionDecl>(DR->getDecl()))
        Out.push_back({usrOf(FD), qualName(FD), typeString(Ctx, FD->getType())});
    for (const Stmt *Child : S->children()) addFunctionsIn(Child, Out);
  }

  void locateText(const Expr *Callee, const Expr *Field, CallFact &C) {
    SourceManager &SM = Ctx.getSourceManager();
    const SourceLocation Ls[] = {Callee->getBeginLoc(), Callee->getEndLoc(), Field->getBeginLoc(),
                                 Field->getEndLoc()};
    // All from the same file or the same macro expansion. A macro argument in
    // the middle is fine: its parameter is what is written there.
    for (SourceLocation L : Ls)
      if (L.isInvalid() || SM.getFileID(L) != SM.getFileID(Ls[0])) return;
    SourceLocation End = SM.getSpellingLoc(Ls[1]);
    auto Next = Lexer::findNextToken(End, SM, Ctx.getLangOpts());
    FileID F = SM.getFileID(End);
    if (!Next || !Next->is(tok::l_paren) || SM.getFileID(Next->getLocation()) != F) return;
    auto After = [&](SourceLocation L) {
      return SM.getFileOffset(Lexer::getLocForEndOfToken(SM.getSpellingLoc(L), 0, SM, Ctx.getLangOpts()));
    };
    for (SourceLocation L : Ls)
      if (SM.getFileID(SM.getSpellingLoc(L)) != F) return;
    C.ArgsBegin = SM.getFileOffset(Next->getLocation()) + 1;
    C.FieldBegin = SM.getFileOffset(SM.getSpellingLoc(Ls[2]));
    C.FieldEnd = After(Ls[3]);
  }

  void addFeature(StringRef F) {
    for (const std::string &Existing : Out.Features)
      if (Existing == F) return;
    Out.Features.push_back(F.str());
  }

  void addCall(const FunctionDecl *FD, SourceLocation L) {
    CallFact C;
    C.Kind = "direct";
    C.CalleeUsr = usrOf(FD);
    C.CalleeName = qualName(FD);
    C.At = Locs.at(L);
    Out.Calls.push_back(std::move(C));
  }

  void addPointerAccess(StringRef Detail, SourceLocation L) {
    addSite("null-deref", Detail, L);
    addSite("out-of-bounds", Detail, L);
    addSite("use-after-free", Detail, L);
  }

  void addSite(StringRef Kind, StringRef Detail, SourceLocation L, bool InnerArray = false) {
    SiteFact S;
    S.InnerArray = InnerArray;
    S.Kind = Kind.str();
    S.Detail = Detail.str();
    S.At = Locs.at(L);
    // Only if the site lies in it, in the same file.
    if (Current.Begin && Current.File == S.At.File && Current.Begin <= S.At.Line && S.At.Line <= Current.End) {
      S.StmtBegin = Current.Begin;
      S.StmtEnd = Current.End;
    }
    Out.Sites.push_back(std::move(S));
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// TU visitor: functions and address-taken functions
// ─────────────────────────────────────────────────────────────────────────────

// An initialiser that no pointer to a variable can come from. Lists what is
// allowed: a compound literal, for example, is a variable without a name.
static bool onlyLiterals(const Stmt *S) {
  if (!S || isa<UnaryExprOrTypeTraitExpr>(S)) return true;
  if (const auto *DR = dyn_cast<DeclRefExpr>(S)) return isa<EnumConstantDecl>(DR->getDecl());
  if (!isa<InitListExpr, CastExpr, ParenExpr, ConstantExpr, StringLiteral, IntegerLiteral,
           FloatingLiteral, CharacterLiteral, ImplicitValueInitExpr, UnaryOperator,
           BinaryOperator>(S))
    return false;
  return llvm::all_of(S->children(), [](const Stmt *C) { return onlyLiterals(C); });
}

class FactsVisitor : public RecursiveASTVisitor<FactsVisitor> {
public:
  FactsVisitor(ASTContext &Ctx, Locator &Locs) : Ctx(Ctx), Locs(Locs), Globals(Ctx) {}

  bool shouldVisitTemplateInstantiations() const { return true; }

  std::vector<FunctionFact> Functions;
  std::vector<FunctionRef> AddressTaken;  // in first-seen order; Python sorts

  bool VisitCallExpr(CallExpr *CE) {
    if (const auto *DR = dyn_cast<DeclRefExpr>(CE->getCallee()->IgnoreParenImpCasts())) DirectCallees.insert(DR);
    return true;
  }

  bool VisitDeclRefExpr(DeclRefExpr *DR) {
    const auto *FD = dyn_cast<FunctionDecl>(DR->getDecl());
    if (!FD || DirectCallees.count(DR)) return true;
    takeAddress(FD);
    return true;
  }

  void takeAddress(StringRef Name) {
    for (const NamedDecl *D : Ctx.getTranslationUnitDecl()->lookup(&Ctx.Idents.get(Name)))
      if (const auto *FD = dyn_cast<FunctionDecl>(D)) takeAddress(FD);
  }

  void takeAddress(const FunctionDecl *FD) {
    std::string U = usrOf(FD);
    if (!U.empty() && SeenAddressTaken.insert(U).second)
      AddressTaken.push_back({U, qualName(FD), typeString(Ctx, FD->getType())});
  }

  // Functions called with no CallExpr or DeclRefExpr naming them.
  bool VisitVarDecl(VarDecl *VD) {
    if (const auto *A = VD->getAttr<CleanupAttr>()) takeAddress(A->getFunctionDecl());
    if (VD->isFileVarDecl() && VD->isThisDeclarationADefinition() != VarDecl::DeclarationOnly &&
        !VD->getDeclContext()->isDependentContext()) {
      if (Locs.inProject(VD->getLocation())) Globals.addGlobal(VD);
      const Expr *Init = VD->getAnyInitializer();
      bool Literal = VD->getType().isConstQualified() && Init && onlyLiterals(Init);
      if (std::string U = usrOf(VD); !U.empty()) (Literal ? LiteralGlobals : OtherGlobals).insert(U);
    }
    return true;
  }

  // Of every file-scope variable this unit defines, with its value.
  std::string globalsHash() const { return Globals.digest(); }

  // The same variables, also of files outside the project: constants whose value
  // refers to no variable or function, and all others.
  std::set<std::string> LiteralGlobals, OtherGlobals;

  bool VisitFunctionDecl(FunctionDecl *FD) {
    bool OutsideMain = FD->hasAttr<ConstructorAttr>() || FD->hasAttr<DestructorAttr>();
    if (OutsideMain) takeAddress(FD);
    if (const auto *A = FD->getAttr<AliasAttr>()) takeAddress(A->getAliasee());
    if (const auto *A = FD->getAttr<IFuncAttr>()) takeAddress(A->getResolver());
    if (!FD->doesThisDeclarationHaveABody() || FD->isDependentContext() || FD->isImplicit() ||
        FD->isInvalidDecl() || FD->isDefaulted())
      return true;
    if (!Locs.inProject(FD->getLocation())) return true;

    FunctionFact F;
    F.Usr = usrOf(FD);
    if (F.Usr.empty()) return true;
    F.Name = qualName(FD);
    F.Signature = typeString(Ctx, FD->getType());
    F.Begin = Locs.at(FD->getLocation());
    F.EndLine = Locs.at(FD->getEndLoc()).Line;
    F.ExternallyVisible = FD->isExternallyVisible();
    F.IsMain = FD->isMain();
    F.IsVariadic = FD->isVariadic();
    if (OutsideMain) F.Features.push_back("runs-outside-main");
    for (unsigned I = 0; I < FD->getNumParams(); ++I)
      F.ParamDecls.push_back(paramDecl(Ctx, FD->getParamDecl(I), I));
    if (const auto *MD = dyn_cast<CXXMethodDecl>(FD)) {
      F.IsMethod = true;
      F.IsVirtual = MD->isVirtual();
      for (const CXXMethodDecl *O : MD->overridden_methods()) F.Overrides.push_back(usrOf(O));
    }

    Normalizer N(Ctx);
    N.addFunction(FD);
    F.AstHash = N.digest();
    if (!DumpNormalized.empty() && F.Name == DumpNormalized) llvm::errs() << N.text() << "\n";

    BodyVisitor BV(Ctx, Locs, F);
    if (const auto *Ctor = dyn_cast<CXXConstructorDecl>(FD))
      for (CXXCtorInitializer *I : Ctor->inits())
        if (I->isWritten()) BV.TraverseStmt(I->getInit());
    BV.addBody(FD->getBody());
    Functions.push_back(std::move(F));
    return true;
  }

private:
  ASTContext &Ctx;
  Locator &Locs;
  Normalizer Globals;
  llvm::SmallPtrSet<const DeclRefExpr *, 32> DirectCallees;
  llvm::StringSet<> SeenAddressTaken;
};

// ─────────────────────────────────────────────────────────────────────────────
// Diagnostics, JSON output, driver
// ─────────────────────────────────────────────────────────────────────────────

class CountingDiagnostics : public DiagnosticConsumer {
public:
  unsigned Errors = 0, Warnings = 0;
  std::vector<std::string> FirstErrors;

  void HandleDiagnostic(DiagnosticsEngine::Level Level, const Diagnostic &Info) override {
    DiagnosticConsumer::HandleDiagnostic(Level, Info);
    if (Level == DiagnosticsEngine::Warning) ++Warnings;
    if (Level < DiagnosticsEngine::Error) return;
    ++Errors;
    if (FirstErrors.size() >= 20) return;
    llvm::SmallString<256> Msg;
    Info.FormatDiagnostic(Msg);
    std::string Where;
    if (Info.hasSourceManager() && Info.getLocation().isValid()) {
      PresumedLoc P = Info.getSourceManager().getPresumedLoc(Info.getLocation());
      if (P.isValid()) Where = std::string(P.getFilename()) + ":" + std::to_string(P.getLine()) + ": ";
    }
    FirstErrors.push_back(Where + std::string(Msg));
  }
};

static void writeRef(json::OStream &J, const FunctionRef &R) {
  J.object([&] {
    J.attribute("usr", json::fixUTF8(R.Usr));
    J.attribute("name", json::fixUTF8(R.Name));
    J.attribute("signature", json::fixUTF8(R.Signature));
  });
}

static void writeLoc(json::OStream &J, const Loc &L) {
  J.attribute("file", json::fixUTF8(L.File));
  J.attribute("line", L.Line);
  J.attribute("col", L.Col);
}

struct TUResult {
  bool Ran = false;
  std::vector<FunctionFact> Functions;
  std::vector<FunctionRef> AddressTaken;
  std::string GlobalsHash;
  std::set<std::string> LiteralGlobals, OtherGlobals;
};

class FactsConsumer : public ASTConsumer {
public:
  FactsConsumer(CompilerInstance &CI, TUResult &R) : CI(CI), R(R) {}
  void HandleTranslationUnit(ASTContext &Ctx) override {
    Locator Locs(CI.getSourceManager(), CI.getFileManager(), RootDir);
    FactsVisitor V(Ctx, Locs);
    V.TraverseDecl(Ctx.getTranslationUnitDecl());
    R.Ran = true;
    R.Functions = std::move(V.Functions);
    R.AddressTaken = std::move(V.AddressTaken);
    R.GlobalsHash = V.globalsHash();
    R.LiteralGlobals = std::move(V.LiteralGlobals);
    R.OtherGlobals = std::move(V.OtherGlobals);
  }

private:
  CompilerInstance &CI;
  TUResult &R;
};

class FactsAction : public ASTFrontendAction {
public:
  explicit FactsAction(TUResult &R) : R(R) {}
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI, StringRef) override {
    return std::make_unique<FactsConsumer>(CI, R);
  }

private:
  TUResult &R;
};

class FactsActionFactory : public tooling::FrontendActionFactory {
public:
  explicit FactsActionFactory(TUResult &R) : R(R) {}
  std::unique_ptr<FrontendAction> create() override { return std::make_unique<FactsAction>(R); }

private:
  TUResult &R;
};

int main(int argc, const char **argv) {
  llvm::cl::HideUnrelatedOptions(Category);
  llvm::cl::ParseCommandLineOptions(argc, argv, "Vigilant-X AST facts\n");

  llvm::SmallString<256> Root(RootDir.getValue());
  if (llvm::sys::fs::real_path(RootDir.getValue(), Root)) {
    llvm::errs() << "vigilant-facts: cannot resolve --root " << RootDir << "\n";
    return 2;
  }
  RootDir = std::string(Root);

  std::string Err;
  std::unique_ptr<tooling::CompilationDatabase> DB =
      tooling::CompilationDatabase::loadFromDirectory(BuildPath, Err);
  if (!DB) {
    llvm::errs() << "vigilant-facts: " << Err << "\n";
    return 2;
  }

  tooling::ClangTool Tool(*DB, {SourceFile.getValue()});
  Tool.appendArgumentsAdjuster(tooling::getInsertArgumentAdjuster(
      "-resource-dir=" VIGILANT_CLANG_RESOURCE_DIR, tooling::ArgumentInsertPosition::END));
  // Engines do not see these either (engines/flags.py). -Wp comes after every -D.
  Tool.appendArgumentsAdjuster(tooling::getInsertArgumentAdjuster(
      {"-fno-sanitize=all", "-Wp,-U_FORTIFY_SOURCE"}, tooling::ArgumentInsertPosition::END));
  CountingDiagnostics Diags;
  Tool.setDiagnosticConsumer(&Diags);

  TUResult R;
  FactsActionFactory Factory(R);
  int Rc = Tool.run(&Factory);

  json::OStream J(llvm::outs());
  J.object([&] {
    J.attribute("schema", kSchema);
    J.attribute("clang_version", VIGILANT_LLVM_VERSION);
    J.attribute("source", json::fixUTF8(SourceFile.getValue()));
    J.attribute("ast_built", R.Ran);
    J.attribute("tool_exit", Rc);
    J.attributeObject("diagnostics", [&] {
      J.attribute("errors", Diags.Errors);
      J.attribute("warnings", Diags.Warnings);
      J.attributeArray("first_errors", [&] {
        for (const std::string &E : Diags.FirstErrors) J.value(json::fixUTF8(E));
      });
    });
    J.attribute("globals_hash", R.GlobalsHash);
    J.attributeArray("literal_globals", [&] {
      for (const std::string &U : R.LiteralGlobals) J.value(json::fixUTF8(U));
    });
    J.attributeArray("other_globals", [&] {
      for (const std::string &U : R.OtherGlobals) J.value(json::fixUTF8(U));
    });
    J.attributeArray("address_taken", [&] {
      for (const FunctionRef &F : R.AddressTaken) writeRef(J, F);
    });
    J.attributeArray("functions", [&] {
      for (const FunctionFact &F : R.Functions) {
        J.object([&] {
          J.attribute("usr", json::fixUTF8(F.Usr));
          J.attribute("name", json::fixUTF8(F.Name));
          J.attribute("signature", json::fixUTF8(F.Signature));
          J.attribute("ast_hash", F.AstHash);
          writeLoc(J, F.Begin);
          J.attribute("end_line", F.EndLine);
          J.attribute("externally_visible", F.ExternallyVisible);
          J.attribute("is_main", F.IsMain);
          J.attribute("is_method", F.IsMethod);
          J.attribute("is_virtual", F.IsVirtual);
          J.attribute("is_variadic", F.IsVariadic);
          J.attributeArray("params", [&] {
            for (const std::string &P : F.ParamDecls) J.value(json::fixUTF8(P));
          });
          J.attributeArray("overrides", [&] {
            for (const std::string &O : F.Overrides) J.value(json::fixUTF8(O));
          });
          J.attributeArray("features", [&] {
            for (const std::string &Feat : F.Features) J.value(Feat);
          });
          J.attributeArray("calls", [&] {
            for (const CallFact &C : F.Calls) {
              J.object([&] {
                J.attribute("kind", C.Kind);
                J.attribute("callee_usr", json::fixUTF8(C.CalleeUsr));
                J.attribute("callee_name", json::fixUTF8(C.CalleeName));
                J.attribute("callee_type", json::fixUTF8(C.CalleeType));
                writeLoc(J, C.At);
                if (C.Kind != "indirect") return;
                J.attribute("through", json::fixUTF8(C.Through));
                J.attribute("text_file", json::fixUTF8(C.TextFile));
                J.attributeArray("text", [&] {
                  for (unsigned N : {C.CalleeBegin, C.ArgsBegin, C.FieldBegin, C.FieldEnd}) J.value(N);
                });
                J.attributeArray("table", [&] {
                  for (const FunctionRef &F : C.Table) writeRef(J, F);
                });
              });
            }
          });
          J.attributeArray("globals", [&] {
            for (const GlobalFact &G : F.Globals) {
              J.object([&] {
                J.attribute("usr", json::fixUTF8(G.Usr));
                J.attribute("name", json::fixUTF8(G.Name));
                J.attribute("type", json::fixUTF8(G.Type));
                J.attribute("is_const", G.IsConst);
                J.attribute("init_hash", G.InitHash);
                J.attribute("holds_pointer", G.HoldsPointer);
              });
            }
          });
          J.attributeArray("sites", [&] {
            for (const SiteFact &S : F.Sites) {
              J.object([&] {
                J.attribute("kind", S.Kind);
                J.attribute("detail", json::fixUTF8(S.Detail));
                writeLoc(J, S.At);
                J.attribute("stmt_begin", S.StmtBegin);
                J.attribute("stmt_end", S.StmtEnd);
                J.attribute("inner_array", S.InnerArray);
              });
            }
          });
        });
      }
    });
  });
  llvm::outs() << "\n";
  // The JSON always describes what happened; the exit code says whether the
  // AST was built at all.
  return R.Ran ? 0 : 1;
}
