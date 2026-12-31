#pragma once

#include <windows.h>
#include <string>

namespace string_util {

	inline std::string wstring_to_utf8(const std::wstring& str)
	{
		if (str.empty()) return "";

		const int len = static_cast<int>(str.length());
		const int size = WideCharToMultiByte(CP_UTF8, 0, str.c_str(), len, nullptr, 0, nullptr, nullptr);
		if (size <= 0) return "";

		std::string out(static_cast<size_t>(size), '\0');
		WideCharToMultiByte(CP_UTF8, 0, str.c_str(), len, &out[0], size, nullptr, nullptr);
		return out;
	}

	inline std::string ansi_to_utf8(const std::string& str)
	{
		if (str.empty()) return "";

		const int len = static_cast<int>(str.length());
		const int size = MultiByteToWideChar(CP_ACP, 0, str.c_str(), len, nullptr, 0);
		if (size <= 0) return "";

		std::wstring out(static_cast<size_t>(size), L'\0');
		MultiByteToWideChar(CP_ACP, 0, str.c_str(), len, &out[0], size);
		return wstring_to_utf8(out);
	}
};
