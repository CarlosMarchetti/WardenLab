#include "guard/blacklist.h"

namespace {

std::vector<std::wstring> split_lines(const wchar_t* text) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (const wchar_t* p = text; *p; ++p) {
        if (*p == L'\n') {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
        } else if (*p != L'\r') {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

} // namespace

const std::vector<std::wstring>& bl_processes() {
    static const std::vector<std::wstring> v = split_lines(
        L"cheatengine.exe\ncheatengine-x86_64.exe\ncheatengine-i386.exe\n"
        L"cheatengine-x86_64-sse4-avx2.exe\ncheat engine.exe\ncheatengine64.exe\ncheatengine32.exe\n"
        L"kernelmoduleunloader.exe\nwindowsrepair.exe\nartmoney.exe\nartmoney64.exe\nwemod.exe\n"
        L"squalr.exe\nmemoryhacking.exe\nmhsx.exe\ntsearch.exe\ngamehack.exe\ngameguardian.exe\n"
        L"scanmem.exe\npince.exe\nreclass.exe\nreclass.net.exe\nreclassex.exe\nreclassex64.exe\n"
        L"hxd.exe\nhxd64.exe\nhxd32.exe\nwinhex.exe\nwinhex64.exe\nghidra.exe\nghidrarun.exe\n"
        L"pyghidra.exe\nx64dbg.exe\nx32dbg.exe\nx96dbg.exe\nollydbg.exe\nida.exe\nida64.exe\n"
        L"idaq.exe\nidaq64.exe\nwindbg.exe\ndnspy.exe\ndnspy-x86.exe\nrecaf.exe\njd-gui.exe\n"
        L"bytecodeviewer.exe\nhttpdebuggerui.exe\nfiddler.exe\ncharles.exe\n"
        L"extreme injector v3.exe\nextreme injector.exe\nextremeinjector.exe\nxenos.exe\n"
        L"xenos64.exe\nghinjector.exe\ngh injector.exe\ngh injector - x64.exe\ngh injector - x86.exe\n"
        L"winject.exe\nremotedll.exe\nremotedll64.exe\ninjector.exe\ndllinjector.exe\n"
        L"dll injector.exe\nkdmapper.exe\nprocesshacker.exe\nsysteminformer.exe\n"
        L"op auto clicker.exe\nopautoclicker.exe\nautoclicker.exe\nauto clicker.exe\n"
        L"gs auto clicker.exe\ngsautoclicker.exe\nspeed autoclicker.exe\nspeedautoclicker.exe\n"
        L"fastclicker.exe\nfree auto clicker.exe\nfreeautoclicker.exe\nmax auto clicker.exe\n"
        L"maxautoclicker.exe\nmurgee auto clicker.exe\nautoclickerbypolar.exe\npolar auto clicker.exe\n"
        L"clickermann.exe\nghostmouse.exe\nghost mouse.exe\nmouse clicker.exe\nmouseclicker.exe\n"
        L"orphamielautoclicker.exe\nxclicker.exe\nautoclick.exe\njitterclick.exe\nbutterflyclick.exe\n"
        L"dragclicker.exe\nautohotkey.exe\nautohotkeyu64.exe\nautohotkeyu32.exe\nautohotkeya32.exe\n"
        L"autohotkey64.exe\nautohotkey32.exe\nautoit3.exe\nautoit3_x64.exe\ntinytask.exe\n"
        L"macrorecorder.exe\njitbit macro recorder.exe\npulover's macro creator.exe\n"
        L"macrocreator.exe\nmacro express.exe\nmacexp.exe\nmouserecorder.exe\n"
        L"minimousemacro.exe\nmini mouse macro.exe\nperfectautomation.exe\nkeyran.exe\n"
        L"do it again.exe\nautomouseclick.exe\nwurst.exe\nhuzuni.exe\nnodus.exe\nvape.exe\n"
        L"vapelite.exe\nvape lite.exe\nvapev4.exe\nliquidbounce.exe\naristois.exe\ndrip.exe\n"
        L"dripclient.exe\nwhiteout.exe\nslinky.exe\nravenb+.exe\nkoid.exe\nitami.exe\nakrien.exe\n"
        L"novoline.exe\nsalhack.exe\nclumsy.exe\nclumsy64.exe\nclumsy-x64.exe\nlagswitch.exe\n"
        L"lag switch.exe\nfrida.exe\nfrida-server.exe\nfrida-inject.exe\nfrida-trace.exe\n"
        L"frida-ps.exe\nfrida-kill.exe\nfrida-ls-devices.exe\nfrida-discover.exe\nfrida-portal.exe\n"
        L"frida-helper-32.exe\nfrida-helper-64.exe\nfrida-helper-x86.exe\nfrida-helper-x86_64.exe\n"
        L"hluda-server.exe\nhluda-inject.exe\nflorida-server.exe"
    );
    return v;
}

const std::vector<std::wstring>& bl_dlls() {
    static const std::vector<std::wstring> v = split_lines(
        L"speedhack-x86_64.dll\nspeedhack-i386.dll\nspeedhack.dll\nvehdebug-x86_64.dll\n"
        L"vehdebug-i386.dll\nluaclient-x86_64.dll\nluaclient-i386.dll\nallochook-x86_64.dll\n"
        L"allochook-i386.dll\nwinhook-x86_64.dll\nwinhook-i386.dll\nced3d9hook.dll\nced3d9hook64.dll\n"
        L"ced3d10hook.dll\nced3d11hook.dll\nced3d11hook64.dll\ndbk64.sys\ndbk32.sys\ntcclib.dll\n"
        L"vape.dll\nvapelite.dll\ndrip.dll\nentropy.dll\nwhiteout.dll\nslinky.dll\nkoid.dll\n"
        L"lua51.dll\nlua5.1.dll\nlua52.dll\nlua53.dll\nlua54.dll\nlua.dll\nluajit.dll\nlua51_64.dll\n"
        L"frida-agent.dll\nfrida-agent-64.dll\nfrida-agent-32.dll\nfrida-gadget.dll\n"
        L"hluda-agent.dll\nhluda-gadget.dll\nflorida-agent.dll\nflorida-gadget.dll"
    );
    return v;
}

const std::vector<std::wstring>& bl_window_titles() {
    static const std::vector<std::wstring> v = split_lines(
        L"cheat engine\nmemory hacking software\nmhs x\nghidra\ncodebrowser\nx64dbg\nx32dbg\n"
        L"ollydbg\nida pro\nreclass"
    );
    return v;
}

const std::vector<std::wstring>& bl_kernel_substrings() {
    static const std::vector<std::wstring> v = split_lines(
        L"dbk64\ndbk32\ncedriver\nkprocesshacker\nksysteminformer\nblackbone\nkdmapper\n"
        L"iqvw64e\nwindivert"
    );
    return v;
}
