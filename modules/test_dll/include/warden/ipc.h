#pragma once

// Contrato de IPC entre test_dll.dll e warden.TargetDummy.
namespace warden::ipc {

inline constexpr int kProtocolVersion = 1;
inline constexpr int kLoaderClassic = 1;   // DLL listada no loader (LoadLibraryW)
inline constexpr int kLoaderManualMap = 2; // mapeada a mao (sem registro no loader)

inline constexpr const char* kTargetClassSlash = "warden/TargetDummy";
inline constexpr const char* kTargetClassDotted = "warden.TargetDummy";
inline constexpr const char* kTargetMethod = "receiveDllMessage";
inline constexpr const char* kTargetSignature = "(IIIIJJLjava/lang/String;)Ljava/lang/String;";
inline constexpr const char* kDllNote = "warden/test_dll v1";

inline constexpr const wchar_t* kLogPrefix = L"warden_dll_";
inline constexpr const wchar_t* kLogSuffix = L".log";

} // namespace warden::ipc
