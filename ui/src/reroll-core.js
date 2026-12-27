// The original Reroll plugin core (Kayon, GPL-3.0-or-later): strings, DigitRoller, Backend, global state,
// results list, process picker, settings and disclaimer. Moved unchanged from engine.js (Malory 0.9.4-alpha.21).
import { callable } from './vendor/decky-api.js';
import { GamepadButton$1, NavEntryPositionPreferences } from './vendor/decky-ui-enums.js';
import { QRCodeSVG } from './vendor/qrcode.js';
import { FaCaretDown, FaCaretUp, FaCog, RiAlertFill, RiArrowDropLeftLine, RiArrowDropRightLine } from './vendor/react-icons.js';
import { proxy, useSnapshot } from './vendor/valtio.js';

var InternalRouting;
(function (InternalRouting) {
    InternalRouting[InternalRouting["Main"] = 0] = "Main";
    InternalRouting[InternalRouting["ProcessDetails"] = 1] = "ProcessDetails";
    InternalRouting[InternalRouting["Settings"] = 2] = "Settings";
})(InternalRouting || (InternalRouting = {}));
var ValueTypes;
(function (ValueTypes) {
    ValueTypes[ValueTypes["Int8"] = 1] = "Int8";
    ValueTypes[ValueTypes["Int16"] = 2] = "Int16";
    ValueTypes[ValueTypes["Int32"] = 3] = "Int32";
    ValueTypes[ValueTypes["Int64"] = 4] = "Int64";
    ValueTypes[ValueTypes["Float32"] = 5] = "Float32";
    ValueTypes[ValueTypes["Float64"] = 6] = "Float64";
})(ValueTypes || (ValueTypes = {}));
var ScanOptions;
(function (ScanOptions) {
    ScanOptions[ScanOptions["FloatUnrounded"] = 0] = "FloatUnrounded";
    ScanOptions[ScanOptions["FloatRounded"] = 1] = "FloatRounded";
    ScanOptions[ScanOptions["FloatExtreme"] = 2] = "FloatExtreme";
    ScanOptions[ScanOptions["FloatTruncated"] = 3] = "FloatTruncated";
})(ScanOptions || (ScanOptions = {}));
const MIN_RESULTS_THRESHOLD = 10;
const MAX_RESULTS_THRESHOLD = 100;

var ACTION_INCREASE$1 = "增加";
var ACTION_DECREASE$1 = "减少";
var ACTION_MOVE$1 = "移动";
var ACTION_PREV_PAGE$1 = "上页";
var ACTION_NEXT_PAGE$1 = "下页";
var ACTION_RESET$1 = "重置";
var ACTION_DIGIT_MIN$1 = "最小";
var ACTION_DIGIT_MAX$1 = "最大";
var ACTION_BACK$1 = "返回";
var ACTION_EDIT$1 = "编辑";
var ACTION_CHANGE_VALUE$1 = "更改此值";
var ACTION_CHANGE_ALL_VALUES$1 = "更改全部";
var GAME_INACTIVE$1 = "游戏未启动";
var FIRST_SCAN$1 = "新的扫描";
var NEXT_SCAN$1 = "再次扫描";
var UNDO_SCAN$1 = "撤销";
var RESET_SCAN$1 = "重置";
var FOUND$1 = "找到";
var SETTINGS$1 = "设置";
var RESET_DEFAULT$1 = "恢复默认设置";
var RESULTS_THRESHOLD$1 = "结果显示阈值";
var SCAN_OPTION_FLOAT$1 = "浮点数选项";
var SCAN_OPTION_FLOAT_UNROUNDED$1 = "不舍入";
var SCAN_OPTION_FLOAT_ROUNDED$1 = "舍入 (四舍五入)";
var SCAN_OPTION_FLOAT_EXTREME$1 = "舍入 (取极值)";
var SCAN_OPTION_FLOAT_TRUNCATED$1 = "截断";
var WRONG_PROCESS$1 = "错误的进程？";
var REPORT_ISSUE$1 = "报告问题";
var TERMS_OF_USE_DISCLAIMER$1 = "使用条款与免责声明";
var AGREE$1 = " 同意";
var DISCLAIMER_REROLL$1 = "<b>Malory</b> 是一款通用的内存研究工具。本程序独立开发，<b>不包含</b>任何属于第三方游戏开发商或发行商的专有资产、受版权保护的源代码或破解机制。";
var DISCLAIMER_ROOT$1 = "<b>Root 权限</b>：本插件需要 <b>Root 权限</b> 以执行内存读写操作。继续操作即表示您授权本软件完全访问系统进程内存。";
var DISCLAIMER_AS_IS$1 = "<b>按原样提供与免责</b>：本软件按<b>原样</b>提供，不附带任何形式的保证。开发者不对系统不稳定、数据丢失或账号相关问题承担责任。";
var DISCLAIMER_OFFLINE$1 = "<b>仅限单机</b>：本工具仅限用于<b>单机/离线</b>环境。<b>严禁</b>在任何在线或多人游戏中使用。";
var zhCn = {
	ACTION_INCREASE: ACTION_INCREASE$1,
	ACTION_DECREASE: ACTION_DECREASE$1,
	ACTION_MOVE: ACTION_MOVE$1,
	ACTION_PREV_PAGE: ACTION_PREV_PAGE$1,
	ACTION_NEXT_PAGE: ACTION_NEXT_PAGE$1,
	ACTION_RESET: ACTION_RESET$1,
	ACTION_DIGIT_MIN: ACTION_DIGIT_MIN$1,
	ACTION_DIGIT_MAX: ACTION_DIGIT_MAX$1,
	ACTION_BACK: ACTION_BACK$1,
	ACTION_EDIT: ACTION_EDIT$1,
	ACTION_CHANGE_VALUE: ACTION_CHANGE_VALUE$1,
	ACTION_CHANGE_ALL_VALUES: ACTION_CHANGE_ALL_VALUES$1,
	GAME_INACTIVE: GAME_INACTIVE$1,
	FIRST_SCAN: FIRST_SCAN$1,
	NEXT_SCAN: NEXT_SCAN$1,
	UNDO_SCAN: UNDO_SCAN$1,
	RESET_SCAN: RESET_SCAN$1,
	FOUND: FOUND$1,
	SETTINGS: SETTINGS$1,
	RESET_DEFAULT: RESET_DEFAULT$1,
	RESULTS_THRESHOLD: RESULTS_THRESHOLD$1,
	SCAN_OPTION_FLOAT: SCAN_OPTION_FLOAT$1,
	SCAN_OPTION_FLOAT_UNROUNDED: SCAN_OPTION_FLOAT_UNROUNDED$1,
	SCAN_OPTION_FLOAT_ROUNDED: SCAN_OPTION_FLOAT_ROUNDED$1,
	SCAN_OPTION_FLOAT_EXTREME: SCAN_OPTION_FLOAT_EXTREME$1,
	SCAN_OPTION_FLOAT_TRUNCATED: SCAN_OPTION_FLOAT_TRUNCATED$1,
	WRONG_PROCESS: WRONG_PROCESS$1,
	REPORT_ISSUE: REPORT_ISSUE$1,
	TERMS_OF_USE_DISCLAIMER: TERMS_OF_USE_DISCLAIMER$1,
	AGREE: AGREE$1,
	DISCLAIMER_REROLL: DISCLAIMER_REROLL$1,
	DISCLAIMER_ROOT: DISCLAIMER_ROOT$1,
	DISCLAIMER_AS_IS: DISCLAIMER_AS_IS$1,
	DISCLAIMER_OFFLINE: DISCLAIMER_OFFLINE$1
};

var ACTION_INCREASE = "増やす";
var ACTION_DECREASE = "減らす";
var ACTION_MOVE = "移動";
var ACTION_PREV_PAGE = "前へ";
var ACTION_NEXT_PAGE = "次へ";
var ACTION_RESET = "リセット";
var ACTION_DIGIT_MIN = "最小";
var ACTION_DIGIT_MAX = "最大";
var ACTION_BACK = "戻る";
var ACTION_EDIT = "編集";
var ACTION_CHANGE_VALUE = "値を変更";
var ACTION_CHANGE_ALL_VALUES = "全て変更";
var GAME_INACTIVE = "ゲーム未起動";
var FIRST_SCAN = "新規スキャン";
var NEXT_SCAN = "次をスキャン";
var UNDO_SCAN = "元に戻す";
var RESET_SCAN = "リセット";
var FOUND = "検索結果";
var SETTINGS = "設定";
var RESET_DEFAULT = "初期設定に戻す";
var RESULTS_THRESHOLD = "結果表示しきい値";
var SCAN_OPTION_FLOAT = "浮動小数点数オプション";
var SCAN_OPTION_FLOAT_UNROUNDED = "丸めなし";
var SCAN_OPTION_FLOAT_ROUNDED = "丸め (四捨五入)";
var SCAN_OPTION_FLOAT_EXTREME = "丸め (端数処理)";
var SCAN_OPTION_FLOAT_TRUNCATED = "切り捨て";
var WRONG_PROCESS = "違うゲームですか？";
var REPORT_ISSUE = "問題を報告";
var TERMS_OF_USE_DISCLAIMER = "利用規約および免責事項";
var AGREE = "同意する";
var DISCLAIMER_REROLL = "<b>Malory</b> は汎用的なメモリ研究ツールです。本プログラムは独立して開発されており、第三者のゲーム開発者またはパブリッシャーに帰属するプロプライエタリな資産、著作権で保護されたソースコード、または回避メカニズムは<b>含まれていません</b>。";
var DISCLAIMER_ROOT = "<b>Root 権限</b>：本プラグインはメモリの読み書き操作を実行するために <b>Root 権限</b> を必要とします。続行することにより、本ソフトウェアにシステムプロセスメモリへの完全なアクセス権を付与するものとみなされます。";
var DISCLAIMER_AS_IS = "<b>現状有姿での提供および免責</b>：本ソフトウェアは<b>「現状有姿（AS IS）」</b>で提供され、いかなる保証も行いません。開発者は、システムの不安定化、データの紛失、またはアカウント関連の問題について一切の責任を負いません。";
var DISCLAIMER_OFFLINE = "<b>オフライン専用</b>：本ツールは<b>シングルプレイヤー/オフライン</b>環境での使用に限定されています。オンラインまたはマルチプレイヤーゲームでの使用は<b>厳禁</b>です。";
var ja = {
	ACTION_INCREASE: ACTION_INCREASE,
	ACTION_DECREASE: ACTION_DECREASE,
	ACTION_MOVE: ACTION_MOVE,
	ACTION_PREV_PAGE: ACTION_PREV_PAGE,
	ACTION_NEXT_PAGE: ACTION_NEXT_PAGE,
	ACTION_RESET: ACTION_RESET,
	ACTION_DIGIT_MIN: ACTION_DIGIT_MIN,
	ACTION_DIGIT_MAX: ACTION_DIGIT_MAX,
	ACTION_BACK: ACTION_BACK,
	ACTION_EDIT: ACTION_EDIT,
	ACTION_CHANGE_VALUE: ACTION_CHANGE_VALUE,
	ACTION_CHANGE_ALL_VALUES: ACTION_CHANGE_ALL_VALUES,
	GAME_INACTIVE: GAME_INACTIVE,
	FIRST_SCAN: FIRST_SCAN,
	NEXT_SCAN: NEXT_SCAN,
	UNDO_SCAN: UNDO_SCAN,
	RESET_SCAN: RESET_SCAN,
	FOUND: FOUND,
	SETTINGS: SETTINGS,
	RESET_DEFAULT: RESET_DEFAULT,
	RESULTS_THRESHOLD: RESULTS_THRESHOLD,
	SCAN_OPTION_FLOAT: SCAN_OPTION_FLOAT,
	SCAN_OPTION_FLOAT_UNROUNDED: SCAN_OPTION_FLOAT_UNROUNDED,
	SCAN_OPTION_FLOAT_ROUNDED: SCAN_OPTION_FLOAT_ROUNDED,
	SCAN_OPTION_FLOAT_EXTREME: SCAN_OPTION_FLOAT_EXTREME,
	SCAN_OPTION_FLOAT_TRUNCATED: SCAN_OPTION_FLOAT_TRUNCATED,
	WRONG_PROCESS: WRONG_PROCESS,
	REPORT_ISSUE: REPORT_ISSUE,
	TERMS_OF_USE_DISCLAIMER: TERMS_OF_USE_DISCLAIMER,
	AGREE: AGREE,
	DISCLAIMER_REROLL: DISCLAIMER_REROLL,
	DISCLAIMER_ROOT: DISCLAIMER_ROOT,
	DISCLAIMER_AS_IS: DISCLAIMER_AS_IS,
	DISCLAIMER_OFFLINE: DISCLAIMER_OFFLINE
};

const strings = {
    'zh-cn': zhCn,
    ja: ja,
};
let __lang = '';
const getLanguage = () => {
    if (__lang) {
        return __lang;
    }
    // or this method
    // await window.SteamClient.Settings.GetCurrentLanguage() => schinese
    __lang = window.LocalizationManager.m_rgLocalesToUse[0];
    return __lang;
};
const Trans = (key, def) => {
    const lang = getLanguage();
    if (lang === 'en') {
        return def;
    }
    const currentLocale = strings[lang];
    return currentLocale?.[key] ?? def;
};

const audioCache = {};
const PlaySound = (sound) => {
    try {
        window.SteamUIStore.m_GamepadUIAudioStore.m_AudioPlaybackManager.PlayAudioURL(`https://steamloopback.host/sounds/${sound}`);
    }
    catch {
        // Fallback
        let audio = audioCache[sound];
        if (!audio) {
            audio = new Audio(`https://steamloopback.host/sounds/${sound}`);
            audioCache[sound] = audio;
        }
        audio.play();
    }
};
const ROLLER_CONFIGS = {
    [ValueTypes.Int8]: {
        length: 3, // 0-255
        charset: '0123456789'.split(''),
        hasDecimal: false,
    },
    [ValueTypes.Int16]: {
        length: 5, // 0-65535
        charset: '0123456789'.split(''),
        hasDecimal: false,
    },
    [ValueTypes.Int32]: {
        length: 10, // 0-4294967295
        charset: '0123456789'.split(''),
        hasDecimal: false,
    },
    [ValueTypes.Int64]: {
        length: 19, // 0-1.84e19
        charset: '0123456789'.split(''),
        hasDecimal: false,
    },
    [ValueTypes.Float32]: {
        length: 12,
        charset: '0123456789.'.split(''),
        hasDecimal: true,
    },
    [ValueTypes.Float64]: {
        length: 20,
        charset: '0123456789.'.split(''),
        hasDecimal: true,
    },
};
const DigitRollerMetadata = (type, initialValue) => {
    const config = ROLLER_CONFIGS[type];
    const paddedValue = initialValue.padStart(config.length, '0');
    const finalString = paddedValue.slice(-config.length);
    const initialDigits = finalString.split('');
    return {
        ...config,
        initialDigits,
    };
};
const ValueTypeOptions = Object.keys(ValueTypes)
    .filter(key => isNaN(Number(key))) // 过滤掉反向映射产生的数字 Key
    .map(key => ({
    label: key,
    value: ValueTypes[key],
}));
const ValueTypeMap = new Map(Object.entries(ValueTypes)
    .filter(([, value]) => typeof value === 'number')
    .map(([key, value]) => [value, key]));
const ResolveAppIconURL = (app) => {
    if (!app || !app.icon_hash) {
        return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAIAAAD8GO2jAAAAGXRFWHRTb2Z0d2FyZQBBZG9iZSBJbWFnZVJlYWR5ccllPAAAATdJREFUeNq0llkOwyAMRGnFpSr1q/e/0zTdiLHHA6RKPlACeJ43klxu90fZLgBsfA2/G3+fT9rxWk6+TgfU8oklLKDQabsDZmcOgDGAk24DcMT5t1X1joBIxxvvONzTnpXKViC87pYiLFiRCNA2GhL1PdYJqgbbKr42MCmijB0GV8FhF7VSG1FdDN0CLYLmfspAwgCvIH4Ay3deR1EpzRoVlXbCAsNJxy6K2U8Y0Azb+1YpSZFn2CJ4OX3cKklfnxz6JufTrB7VYvE3I+a78ulpRhJ8SWowz+gT4oLIixwxlCGTE14VsX/WGZn7synyjGn1LEXubHCVGXX1TbbbhZZWl206TphZzevMuyg7NZq3AFClSDCjNhUW/cyS+koEo8epCMSH6YD0cgSr0iECaY1jf4+lPAUYAEghn64Od0CoAAAAAElFTkSuQmCC';
    }
    return `/assets/${app.gameid}/${app.icon_hash}.jpg?c=${app.local_cache_version}`;
};
// 3.40282346638528859811704183484516925440e+38
const MaxFloat32 = 2 ** 127 * (1 + (1 - 2 ** -23));
// 1.79769313486231570814527423731704356798070e+308
const MaxFloat64 = Number.MAX_VALUE;
const MaxUInt8 = 2n ** 8n - 1n; // 255n
const MaxUInt16 = 2n ** 16n - 1n; // 65535n
const MaxUInt32 = 2n ** 32n - 1n; // 4294967295n
const MaxUInt64 = 2n ** 64n - 1n; // 18446744073709551615n
const IsValueValid = (inputValue, type) => {
    if (type === ValueTypes.Float32 || type === ValueTypes.Float64) {
        const num = parseFloat(inputValue);
        if (isNaN(num) || !isFinite(num) || num < 0) {
            return false;
        }
        if (type === ValueTypes.Float32) {
            return num <= MaxFloat32;
        }
        return num <= MaxFloat64;
    }
    try {
        const num = BigInt(inputValue);
        switch (type) {
            case ValueTypes.Int8:
                return num <= MaxUInt8;
            case ValueTypes.Int16:
                return num <= MaxUInt16;
            case ValueTypes.Int32:
                return num <= MaxUInt32;
            case ValueTypes.Int64: {
                return num <= MaxUInt64;
            }
        }
    }
    catch {
        /* empty */
    }
    return false;
};
const ActionSoundEffects = {
    ScanTypeChanged: 'deck_ui_tab_transition_01.wav',
    FirstScan: 'desktop_toast_default.wav',
    NextScan: 'desktop_toast_default.wav',
    DigitRollerTyping: 'deck_ui_typing.wav',
    DigitRollerIn: 'deck_ui_side_menu_fly_in.wav',
    DigitRollerOut: 'deck_ui_side_menu_fly_out.wav',
    DigitRollerError: 'deck_ui_default_activation.wav',
    ChangeValues: 'deck_ui_tab_transition_01.wav',
};

const baseCross = 'M10.6667 1C10.6667 0.447715 11.1144 0 11.6667 0H20.3333C20.8856 0 21.3333 0.447715 21.3333 1V10.6667H31C31.5523 10.6667 32 11.1144 32 11.6667V20.3333C32 20.8856 31.5523 21.3333 31 21.3333H21.3333V31C21.3333 31.5523 20.8856 32 20.3333 32H11.6667C11.1144 32 10.6667 31.5523 10.6667 31V21.3333H1C0.447715 21.3333 0 20.8856 0 20.3333V11.6667C0 11.1144 0.447715 10.6667 1 10.6667H10.6667V1Z';
const arrows = {
    up: 'M12.4444 5.33333L16 1.77778L19.5556 5.33333H12.4444Z',
    down: 'M19.5556 26.6667L16 30.2222L12.4444 26.6667H19.5556Z',
    left: 'M5.33333 19.5556L1.77778 16L5.33333 12.4444V19.5556Z',
    right: 'M26.6667 12.4444L30.2222 16L26.6667 19.5556V12.4444Z',
};
const SharedDpad = (props) => {
    const size = props.size ?? 18;
    return (SP_JSX.jsxs("div", { style: {
            display: 'flex',
            alignItems: 'center',
            gap: 4,
            fontSize: 10,
        }, children: [SP_JSX.jsx("div", { style: {
                    width: size,
                    height: size,
                }, children: SP_JSX.jsxs("svg", { width: "100%", height: "100%", viewBox: "0 0 32 32", fill: "none", xmlns: "http://www.w3.org/2000/svg", children: [SP_JSX.jsx("path", { fillRule: "evenodd", clipRule: "evenodd", d: baseCross, fill: "white" }), props.up && SP_JSX.jsx("path", { d: arrows.up, fill: "black" }), props.down && SP_JSX.jsx("path", { d: arrows.down, fill: "black" }), props.left && SP_JSX.jsx("path", { d: arrows.left, fill: "black" }), props.right && SP_JSX.jsx("path", { d: arrows.right, fill: "black" })] }) }), SP_JSX.jsx("div", { style: {
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'center',
                    lineHeight: '12px',
                }, children: props.children })] }));
};

const SharedButtons = (props) => {
    const size = props.size ?? 18;
    return (SP_JSX.jsxs("div", { style: {
            display: 'flex',
            alignItems: 'center',
            gap: 4,
            fontSize: 10,
        }, children: [SP_JSX.jsx("div", { style: {
                    width: size,
                    height: size,
                }, children: SP_JSX.jsxs("svg", { width: "100%", height: "100%", viewBox: "0 0 32 32", fill: "none", xmlns: "http://www.w3.org/2000/svg", children: [SP_JSX.jsx("mask", { id: "path-1-inside-1_1967_17030", fill: "white", children: SP_JSX.jsx("path", { d: "M21.091 7.09091C21.091 9.90254 18.8117 12.1818 16.0001 12.1818C13.1885 12.1818 10.9092 9.90254 10.9092 7.09091C10.9092 4.27928 13.1885 2 16.0001 2C18.8117 2 21.091 4.27928 21.091 7.09091Z" }) }), SP_JSX.jsx("path", { d: "M19.091 7.09091C19.091 8.79797 17.7072 10.1818 16.0001 10.1818V14.1818C19.9163 14.1818 23.091 11.0071 23.091 7.09091H19.091ZM16.0001 10.1818C14.293 10.1818 12.9092 8.79797 12.9092 7.09091H8.90918C8.90918 11.0071 12.0839 14.1818 16.0001 14.1818V10.1818ZM12.9092 7.09091C12.9092 5.38385 14.293 4 16.0001 4V0C12.0839 0 8.90918 3.17471 8.90918 7.09091H12.9092ZM16.0001 4C17.7072 4 19.091 5.38385 19.091 7.09091H23.091C23.091 3.17471 19.9163 0 16.0001 0V4Z", fill: "white", mask: "url(#path-1-inside-1_1967_17030)" }), props.y && (SP_JSX.jsx("path", { d: "M21.091 7.09091C21.091 9.90254 18.8117 12.1818 16.0001 12.1818C13.1885 12.1818 10.9092 9.90254 10.9092 7.09091C10.9092 4.27928 13.1885 2 16.0001 2C18.8117 2 21.091 4.27928 21.091 7.09091Z", fill: "white" })), SP_JSX.jsx("mask", { id: "path-3-inside-2_1967_17003", fill: "white", children: SP_JSX.jsx("path", { d: "M21.091 24.9091C21.091 22.0975 18.8117 19.8182 16.0001 19.8182C13.1885 19.8182 10.9092 22.0975 10.9092 24.9091C10.9092 27.7207 13.1885 30 16.0001 30C18.8117 30 21.091 27.7207 21.091 24.9091Z" }) }), SP_JSX.jsx("path", { d: "M19.091 24.9091C19.091 23.202 17.7072 21.8182 16.0001 21.8182V17.8182C19.9163 17.8182 23.091 20.9929 23.091 24.9091H19.091ZM16.0001 21.8182C14.293 21.8182 12.9092 23.202 12.9092 24.9091H8.90918C8.90918 20.9929 12.0839 17.8182 16.0001 17.8182V21.8182ZM12.9092 24.9091C12.9092 26.6162 14.293 28 16.0001 28V32C12.0839 32 8.90918 28.8253 8.90918 24.9091H12.9092ZM16.0001 28C17.7072 28 19.091 26.6162 19.091 24.9091H23.091C23.091 28.8253 19.9163 32 16.0001 32V28Z", fill: "white", mask: "url(#path-3-inside-2_1967_17003)" }), props.a && (SP_JSX.jsx("path", { d: "M21.091 24.9091C21.091 22.0975 18.8117 19.8182 16.0001 19.8182C13.1885 19.8182 10.9092 22.0975 10.9092 24.9091C10.9092 27.7207 13.1885 30 16.0001 30C18.8117 30 21.091 27.7207 21.091 24.9091Z", fill: "white" })), SP_JSX.jsx("mask", { id: "path-4-inside-2_1967_17030", fill: "white", children: SP_JSX.jsx("path", { d: "M7.09091 10.9091C9.90254 10.9091 12.1818 13.1884 12.1818 16C12.1818 18.8117 9.90254 21.0909 7.09091 21.0909C4.27928 21.0909 2 18.8117 2 16C2 13.1884 4.27928 10.9091 7.09091 10.9091Z" }) }), SP_JSX.jsx("path", { d: "M7.09091 12.9091C8.79797 12.9091 10.1818 14.293 10.1818 16H14.1818C14.1818 12.0838 11.0071 8.90912 7.09091 8.90912V12.9091ZM10.1818 16C10.1818 17.7071 8.79797 19.0909 7.09091 19.0909V23.0909C11.0071 23.0909 14.1818 19.9162 14.1818 16H10.1818ZM7.09091 19.0909C5.38385 19.0909 4 17.7071 4 16H0C0 19.9162 3.17471 23.0909 7.09091 23.0909V19.0909ZM4 16C4 14.293 5.38385 12.9091 7.09091 12.9091V8.90912C3.17471 8.90912 0 12.0838 0 16H4Z", fill: "white", mask: "url(#path-4-inside-2_1967_17030)" }), props.x && (SP_JSX.jsx("path", { d: "M7.09091 10.9091C9.90254 10.9091 12.1818 13.1884 12.1818 16C12.1818 18.8117 9.90254 21.0909 7.09091 21.0909C4.27928 21.0909 2 18.8117 2 16C2 13.1884 4.27928 10.9091 7.09091 10.9091Z", fill: "white" })), SP_JSX.jsx("mask", { id: "path-6-inside-3_1967_17030", fill: "white", children: SP_JSX.jsx("path", { d: "M24.9091 10.9091C22.0975 10.9091 19.8182 13.1884 19.8182 16C19.8182 18.8117 22.0975 21.0909 24.9091 21.0909C27.7207 21.0909 30 18.8117 30 16C30 13.1884 27.7207 10.9091 24.9091 10.9091Z" }) }), SP_JSX.jsx("path", { d: "M24.9091 12.9091C23.202 12.9091 21.8182 14.293 21.8182 16H17.8182C17.8182 12.0838 20.9929 8.90912 24.9091 8.90912V12.9091ZM21.8182 16C21.8182 17.7071 23.202 19.0909 24.9091 19.0909V23.0909C20.9929 23.0909 17.8182 19.9162 17.8182 16H21.8182ZM24.9091 19.0909C26.6162 19.0909 28 17.7071 28 16H32C32 19.9162 28.8253 23.0909 24.9091 23.0909V19.0909ZM28 16C28 14.293 26.6162 12.9091 24.9091 12.9091V8.90912C28.8253 8.90912 32 12.0838 32 16H28Z", fill: "white", mask: "url(#path-6-inside-3_1967_17030)" }), props.b && (SP_JSX.jsx("path", { d: "M24.9091 10.9091C22.0975 10.9091 19.8182 13.1884 19.8182 16C19.8182 18.8117 22.0975 21.0909 24.9091 21.0909C27.7207 21.0909 30 18.8117 30 16C30 13.1884 27.7207 10.9091 24.9091 10.9091Z", fill: "white" }))] }) }), SP_JSX.jsx("div", { style: {
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'center',
                    lineHeight: '12px',
                }, children: props.children })] }));
};

const defaultTheme = {
    background: '#46c9b9', // v0.8 Bench accent
    foreground: '#052824',
};
const DigitRoller = (props) => {
    const theme = props.theme ?? defaultTheme;
    const [isEditing, setIsEditing] = SP_REACT.useState(false);
    const prevIsEditing = SP_REACT.useRef(isEditing);
    const meta = DigitRollerMetadata(props.type, props.value);
    const [digits, setDigits] = SP_REACT.useState(meta.initialDigits);
    const [cursor, setCursor] = SP_REACT.useState(meta.length - 1);
    const [isHover, setIsHover] = SP_REACT.useState(false);
    const lastCancelTime = SP_REACT.useRef(0);
    const editingActions = {
        // FooterLegend 溢出了, 这里隐藏一些吧
        // [GamepadButton.DIR_UP]: Trans('ACTION_INCREASE', 'Increase'),
        // [GamepadButton.DIR_DOWN]: Trans('ACTION_DECREASE', 'Decrease'),
        // [GamepadButton.DIR_LEFT]: Trans('ACTION_MOVE', 'Move'),
        // [GamepadButton.DIR_RIGHT]: Trans('ACTION_MOVE', 'Move'),
        // SECONDARY = X
        [GamepadButton$1.SECONDARY]: Trans('ACTION_RESET', 'Reset'),
        // OPTIONS = Y
        [GamepadButton$1.OPTIONS]: Trans('ACTION_DIGIT_MAX', 'Max'),
        // OPTIONS = A
        [GamepadButton$1.OK]: Trans('ACTION_DIGIT_MIN', 'Min'),
        // CANCEL = B
        [GamepadButton$1.CANCEL]: Trans('ACTION_BACK', 'Back'),
    };
    const nonEditingActions = {
        [GamepadButton$1.OK]: Trans('ACTION_EDIT', 'Edit'),
    };
    const leadingZeroCount = SP_REACT.useMemo(() => {
        const idx = digits.findIndex(d => d !== '0');
        return idx === -1 ? digits.length - 1 : idx;
    }, [digits]);
    SP_REACT.useEffect(() => {
        setDigits(DigitRollerMetadata(props.type, props.value).initialDigits);
    }, [props.value, props.type]);
    SP_REACT.useEffect(() => {
        setCursor(meta.length - 1);
    }, [meta.length]);
    SP_REACT.useEffect(() => {
        if (!prevIsEditing.current && isEditing) {
            props.onEnter?.();
        }
        if (prevIsEditing.current && !isEditing) {
            props.onLeave?.();
        }
        prevIsEditing.current = isEditing;
    }, [isEditing, props, props.onEnter, props.onLeave]);
    // @ts-expect-error: supports returning false for bubbling despite void type definition
    const handleDirection = (event) => {
        if (!isEditing) {
            return false;
        }
        const button = event.detail.button;
        if (button !== GamepadButton$1.DIR_LEFT && button !== GamepadButton$1.DIR_RIGHT &&
            button !== GamepadButton$1.DIR_UP && button !== GamepadButton$1.DIR_DOWN) return false;
        event.stopPropagation?.();
        event.preventDefault?.();
        if (!props.mute) PlaySound(ActionSoundEffects.DigitRollerTyping);
        const maxLen = digits.length;
        const { charset } = meta;
        if (button === GamepadButton$1.DIR_RIGHT) {
            setCursor(p => (p + 1) % maxLen);
        }
        else if (button === GamepadButton$1.DIR_LEFT) {
            setCursor(p => (p - 1 + maxLen) % maxLen);
        }
        else if (button === GamepadButton$1.DIR_UP || button === GamepadButton$1.DIR_DOWN) {
            const dir = button === GamepadButton$1.DIR_UP ? 1 : -1;
            const curCharIdx = charset.indexOf(digits[cursor]);
            const nextIdx = (curCharIdx + dir + charset.length) % charset.length;
            const newDigits = [...digits];
            newDigits[cursor] = charset[nextIdx];
            setDigits(newDigits);
            props.onChange(newDigits.join(''));
        }
    };
    // X: Reset
    // @ts-expect-error: supports returning false for bubbling despite void type definition
    const handleSecondaryButton = () => {
        if (!isEditing) {
            return false;
        }
        props.onChange('');
        setCursor(meta.length - 1);
    };
    // Y: Max
    // @ts-expect-error: supports returning false for bubbling despite void type definition
    const handleOptionsButton = () => {
        if (!isEditing) {
            return false;
        }
        // 将当前光标位置设为 9
        if (digits[cursor] !== '9') {
            const newDigits = [...digits];
            newDigits[cursor] = '9';
            props.onChange(newDigits.join(''));
        }
    };
    // A: Min
    // @ts-expect-error: supports returning false for bubbling despite void type definition
    const handleOkButton = (_event) => {
        if (!isEditing) {
            if (!props.disabled) setIsEditing(true);
            return;
        }
        // 将当前光标位置设为 0
        if (digits[cursor] !== '0') {
            const newDigits = [...digits];
            newDigits[cursor] = '0';
            props.onChange(newDigits.join(''));
        }
    };
    const wrapperStyles = {
        display: 'flex',
        paddingInline: '16px',
        paddingBlock: props.isFullscreen ? '4px' : '8px',
        margin: '0 -16px',
        transition: 'background-color .32s cubic-bezier(0.17, 0.45, 0.14, 0.83)',
        backgroundColor: isHover ? '#32373d' : 'transparent',
        gap: 2,
    };
    const focusableStyles = {
        ...(isEditing
            ? { backgroundColor: theme.background, color: theme.foreground }
            : props.isError
                ? { backgroundColor: 'rgba(255, 128, 112, 0.14)', color: '#ff8070' }
                : {
                    backgroundColor: '#191e2b', boxShadow: 'inset 0 0 0 1px rgba(255,255,255,.10)',
                    color: '#e9ecf3',
                }),
    };
    const valueTypeStyles = {
        flex: '0 0 auto',
        width: '18px',
        writingMode: 'vertical-rl',
        textOrientation: 'sideways',
        textTransform: 'uppercase',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        textAlign: 'center',
        whiteSpace: 'nowrap',
        fontSize: '8px',
        letterSpacing: '0',
        overflow: 'hidden',
        borderRadius: '8px',
        ...(props.disabled ? { opacity: 0.5 } : {}),
        ...(props.disabled ? { opacity: 0.5 } : {}),
        ...focusableStyles,
    };
    const containerStyles = {
        flex: '1',
        display: 'flex',
        height: '40px',
        width: '100%',
        gap: props.type === ValueTypes.Int64 || props.type === ValueTypes.Float64 ? 0 : '2px',
        alignItems: 'center',
        borderRadius: '8px',
        alignContent: 'center',
        justifyContent: 'center',
        flexWrap: 'nowrap',
        overflow: 'hidden',
        ...(props.disabled ? { opacity: 0.5 } : {}),
        ...focusableStyles,
    };
    const renderGuide = () => {
        return (SP_JSX.jsxs(SP_JSX.Fragment, { children: [SP_JSX.jsx("style", { children: `
        .digit-roller-guide {
          display: flex;
          gap: 16px;
          align-items: center;
          justify-content: center;
          position: absolute;
          height: 36px;
          width: 100%;
          top: -40px;
          left: -16px;
          padding: 4px 16px 0 16px;
          background-color: #222839; border-radius: 8px;
          color: white;
          z-index: 5;
          overflow: hidden;
        }
      ` }), SP_JSX.jsxs("div", { className: "digit-roller-guide", children: [SP_JSX.jsx(SharedDpad, { left: true, right: true, children: SP_JSX.jsx("div", { children: Trans('ACTION_MOVE', 'Move') }) }), SP_JSX.jsxs(SharedDpad, { up: true, down: true, children: [SP_JSX.jsx("div", { children: Trans('ACTION_INCREASE', 'Increase') }), SP_JSX.jsx("div", { children: Trans('ACTION_DECREASE', 'Decrease') })] }), SP_JSX.jsxs(SharedButtons, { y: true, a: true, children: [SP_JSX.jsx("div", { children: Trans('ACTION_DIGIT_MAX', 'Max') }), SP_JSX.jsx("div", { children: Trans('ACTION_DIGIT_MIN', 'Min') })] }), SP_JSX.jsx(SharedButtons, { x: true, children: SP_JSX.jsx("div", { children: Trans('ACTION_RESET', 'Reset') }) })] })] }));
    };
    return (SP_JSX.jsxs(DFL.Focusable, { autoFocus: props.autoFocus, onGamepadDirection: handleDirection, onButtonDown: props.onNavigationButton, onSecondaryButton: handleSecondaryButton, onOptionsButton: handleOptionsButton, onOKButton: handleOkButton, onGamepadFocus: () => {
            setIsHover(true);
        }, onGamepadBlur: () => {
            setIsHover(false);
            setIsEditing(false);
        }, 
        // @ts-expect-error: supports returning false for bubbling despite void type definition
        onActivate: () => {
            if (props.disabled) {
                return false;
            }
            setIsEditing(true);
        }, 
        // @ts-expect-error: supports returning false for bubbling despite void type definition
        onCancel: () => {
            const now = Date.now();
            if (!isEditing) {
                // 防止输入B连发直接退到了插件列表页
                if (lastCancelTime.current > 0 && now - lastCancelTime.current < 500) {
                    // prevent
                    return;
                }
                // fallthrough
                return false;
            }
            // 记录退出编辑模式的时间, 在一定间隔内阻止下一次Cancel
            lastCancelTime.current = now;
            setIsEditing(false);
        }, actionDescriptionMap: isEditing ? editingActions : nonEditingActions, style: {
            padding: '0',
            position: 'relative',
        }, children: [isEditing && renderGuide(), SP_JSX.jsxs("div", { style: wrapperStyles, children: [props.showType && SP_JSX.jsx("div", { style: valueTypeStyles, children: ValueTypeMap.get(props.type) }), SP_JSX.jsx("div", { style: containerStyles, children: digits.map((d, i) => {
                            const isActive = isEditing && i === cursor;
                            const opacity = i < leadingZeroCount ? 0.3 : 1.0;
                            return (SP_JSX.jsxs("div", { style: {
                                    display: 'flex',
                                    flexDirection: 'column',
                                    alignItems: 'center',
                                    width: '12px',
                                }, children: [SP_JSX.jsx(FaCaretUp, { style: {
                                            fontSize: '10px',
                                            visibility: isActive ? 'visible' : 'hidden',
                                            marginBottom: '-4px',
                                        } }), SP_JSX.jsx("div", { style: {
                                            fontSize: '18px',
                                            fontFamily: 'var(--mono, monospace)', fontVariantNumeric: 'tabular-nums',
                                            opacity,
                                        }, children: d }), SP_JSX.jsx(FaCaretDown, { style: {
                                            fontSize: '10px',
                                            visibility: isActive ? 'visible' : 'hidden',
                                            marginTop: '-4px',
                                        } })] }, i));
                        }) })] })] }));
};

const log = (name, ...args) => {
    console.log(`%c Reroll %c ${name} %c`, 'background: #08667e; color: black;', 'background: #007d9c; color: black;', 'background: transparent;', ...args);
};
const debug = (name, ...args) => {
    console.debug(`%c Reroll %c ${name} %c`, 'background: #08667e; color: black;', 'background: #007d9c; color: black;', 'color: blue;', ...args);
};
const warn = (name, ...args) => {
    console.warn(`%c Reroll %c ${name} %c`, 'background: #08667e; color: black;', 'background: #ffbb00; color: black;', 'color: blue;', ...args);
};
const error = (name, ...args) => {
    console.error(`%c Reroll %c ${name} %c`, 'background: #08667e; color: black;', 'background: #FF0000;', 'background: transparent;', ...args);
};
class Logger {
    static log(name, ...args) {
        log(name, ...args);
    }
    static debug(name, ...args) {
        debug(name, ...args);
    }
    static warn(name, ...args) {
        warn(name, ...args);
    }
    static error(name, ...args) {
        error(name, ...args);
    }
}

const GetSetting = callable('get_setting');
const SetSetting = callable('set_setting');
const Version = callable('version');
const SetRenderResultsThreshold = callable('set_render_results_threshold');
const Clear = callable('clear');
const ResetScan = callable('reset_scan');
const GetGameProcesses = callable('get_game_processes');
const GetRunningExecutables = callable('get_running_executables');
const SelectGameProcess = callable('select_game_process');
const AutoSelectGameProcess = callable('auto_select_game_process');
const ProcessAlive = callable('process_alive');
const FirstScan = callable('first_scan');
const NextScan = callable('next_scan');
const UndoScan = callable('undo_scan');
const ChangeValues = callable('change_values');
const RefreshValues = callable('refresh_values');
var Backend = {
    GetSetting,
    SetSetting,
    Version,
    SetRenderResultsThreshold,
    Clear,
    ResetScan,
    GetGameProcesses,
    GetRunningExecutables,
    SelectGameProcess,
    AutoSelectGameProcess,
    ProcessAlive,
    FirstScan,
    NextScan,
    UndoScan,
    ChangeValues,
    RefreshValues,
};

const NUMBER_RESULTS_PRE_PAGE = 10;
const initialState = {
    version: '0.0.0',
    route: InternalRouting.Main,
    scanType: ValueTypes.Int32,
    scanValue: '',
    scanValueError: false,
    changeValue: '',
    changeValueError: false,
    loading: false,
    game: undefined,
    process: null,
    results: null,
    results_page: 1,
    results_max_page: 1,
    footerLegendVisible: false,
};
const globalState = proxy({ ...initialState });
const rpAttach = { token: 0, timer: null };
const $globalState = {
    navigation: (route) => {
        if (route !== globalState.route) {
            globalState.route = route;
        }
    },
    setScanType: (scanType) => {
        globalState.scanType = scanType;
        globalState.scanValue = '';
        globalState.scanValueError = false;
    },
    adoptUnifiedProcess: (process, appid) => {
        rpAttach.token++;
        if (rpAttach.timer) clearTimeout(rpAttach.timer);
        globalState.unifiedNativeAppid = appid;
        globalState.unifiedNativePid = process.PID;
        globalState.process = process;
    },
    resetScan: (withoutBackend = false) => {
        globalState.scanValue = '';
        globalState.scanValueError = false;
        globalState.changeValue = '';
        globalState.changeValueError = true;
        globalState.results = null;
        if (!withoutBackend && !globalState.unifiedNativePid) {
            Backend.ResetScan().then();
        }
    },
    setScanValue: (value) => {
        globalState.scanValue = value;
        globalState.changeValue = value;
        globalState.changeValueError = false;
    },
    setGame: (game) => {
        const nextGame = game
            ? {
                appid: game.appid,
                gameid: game.gameid,
                display_name: game.display_name,
                icon_hash: game.icon_hash,
                local_cache_version: game.local_cache_version ?? 0,
            }
            : undefined;
        if (globalState.game?.gameid !== nextGame?.gameid) {
            const hadPreviousGame = Boolean(globalState.game);
            $globalState.resetScan(true);
            globalState.game = nextGame;
            globalState.process = null;
            globalState.unifiedNativePid = 0;
            globalState.unifiedNativeAppid = 0;
            if (globalState.route === InternalRouting.ProcessDetails) {
                globalState.route = InternalRouting.Main;
            }
            if (hadPreviousGame) Backend.Clear().then();
        }
        if (nextGame) $globalState.ensureAttached();
    },
    // Attach the game's process in the background (no need to open the process picker): retries every 2 s for up to
    // 3 minutes while the game starts, and drops a selected PID that has exited (game quit and restarted).
    ensureAttached: () => {
        const token = ++rpAttach.token;
        if (rpAttach.timer) clearTimeout(rpAttach.timer);
        const deadline = Date.now() + 180e3;
        const tick = async () => {
            if (token !== rpAttach.token || !globalState.game) return;
            try {
                const current = globalState.process;
                if (current && !(await Backend.ProcessAlive(current.PID))) {
                    if (token !== rpAttach.token || globalState.process !== current) return;
                    globalState.process = null;
                    $globalState.resetScan(true);
                }
                if (!globalState.process && await $globalState.autoSelectGameProcess()) return;
                if (globalState.process) return;
            }
            catch (_e) { /* backend busy: try again */ }
            if (token === rpAttach.token && Date.now() < deadline) rpAttach.timer = setTimeout(tick, 2e3);
        };
        rpAttach.timer = setTimeout(tick, 1e3);
    },
    autoSelectGameProcess: async () => {
        if (!globalState.game) {
            return false;
        }
        if (globalState.process !== null) {
            return true;
        }
        if (globalState.unifiedNativePid)
            return true;        // Find's binding owns the process: asking the backend could reselect and drop it
        const appid = globalState.game.appid;
        const generation = rpAttach.token;
        const selected = await Backend.AutoSelectGameProcess(appid);
        if (generation !== rpAttach.token || globalState.game?.appid !== appid || globalState.unifiedNativePid)
            return Boolean(globalState.process);
        globalState.process = selected;
        $globalState.resetScan();
        return globalState.process !== null;
    },
    selectGameProcess: async (pid) => {
        if (!globalState.game) {
            return;
        }
        if (globalState.process?.PID === pid) {
            return;
        }
        globalState.unifiedNativePid = 0;
        globalState.unifiedNativeAppid = 0;
        globalState.process = await Backend.SelectGameProcess(globalState.game.appid, pid);
        $globalState.resetScan();
    },
    setResults: (results) => {
        if (results) {
            if (results.List === null) {
                results.List = [];
            }
            globalState.results_max_page = Math.max(Math.ceil(results.List.length / NUMBER_RESULTS_PRE_PAGE), 1);
            if (globalState.results_page > globalState.results_max_page) {
                globalState.results_page = 1;
            }
        }
        else {
            globalState.results_page = 1;
            globalState.results_max_page = 1;
        }
        globalState.results = results;
    },
    setResultsCurrentPage: (page) => {
        if (page >= 1 && page <= globalState.results_max_page && globalState.results_page !== page) {
            globalState.results_page = page;
            return true;
        }
        return false;
    },
    updateResultsValues: (newList) => {
        if (globalState.results) {
            globalState.results.List = newList;
        }
    },
    updateRootContainerHeight: (height) => {
        // 通常是480 当 FooterLegend 显示时为 440
        const visible = height < 480;
        if (visible !== globalState.footerLegendVisible) {
            globalState.footerLegendVisible = visible;
        }
    },
};



const Loading = ({ hidden, size }) => {
    const iconSize = size ?? 26;
    return (SP_JSX.jsxs("svg", { width: iconSize, height: iconSize, viewBox: "0 0 24 24", xmlns: "http://www.w3.org/2000/svg", style: {
            display: hidden ? 'none' : '',
        }, children: [SP_JSX.jsx("style", { children: `
        .spinner_ajPY{transform-origin:center;animation:spinner_AtaB .75s infinite linear}@keyframes
          spinner_AtaB{100%{transform:rotate(360deg)}}
      ` }), SP_JSX.jsx("path", { d: "M12,1A11,11,0,1,0,23,12,11,11,0,0,0,12,1Zm0,19a8,8,0,1,1,8-8A8,8,0,0,1,12,20Z", fill: "#fff", opacity: ".25" }), SP_JSX.jsx("path", { d: "M10.14,1.16a11,11,0,0,0-9,8.92A1.59,1.59,0,0,0,2.46,12,1.52,1.52,0,0,0,4.11,10.7a8,8,0,0,1,6.66-6.61A1.42,1.42,0,0,0,12,2.69h0A1.57,1.57,0,0,0,10.14,1.16Z", fill: "#fff", className: "spinner_ajPY" })] }));
};

const AddressItem = SP_REACT.memo(({ item, index, isActive, onFocus, onBlur, onSelect, onActions, previewNumValue, isAutoFocus, }) => {
    const address = item[0];
    const value = item[1];
    const itemNumValue = Number(value);
    return (SP_JSX.jsx(DFL.Focusable, { autoFocus: isAutoFocus, className: "address-item-wrap", onGamepadFocus: onFocus, onGamepadBlur: onBlur, onOKButton: onSelect, onSecondaryButton: onActions, actionDescriptionMap: {
            [GamepadButton$1.DIR_UP]: Trans('ACTION_MOVE', 'Move'),
            [GamepadButton$1.DIR_DOWN]: Trans('ACTION_MOVE', 'Move'),
            [GamepadButton$1.DIR_LEFT]: Trans('ACTION_PREV_PAGE', 'Prev'),
            [GamepadButton$1.DIR_RIGHT]: Trans('ACTION_NEXT_PAGE', 'Next'),
            // OK = A
            [GamepadButton$1.OK]: Trans('ACTION_CHANGE_VALUE', 'Change'),
            [GamepadButton$1.SECONDARY]: 'Address actions',
        }, children: SP_JSX.jsxs("div", { className: `address-item ${isActive ? 'active' : ''}`, style: isActive ? { backgroundColor: 'rgba(66, 155, 207, 0.28)', boxShadow: 'inset 0 0 0 1px rgba(110, 206, 255, 0.9)' } : undefined, children: [SP_JSX.jsx("div", { className: "cursor left", children: SP_JSX.jsx(RiArrowDropRightLine, {}) }), SP_JSX.jsx("div", { className: "cursor right", children: SP_JSX.jsx(RiArrowDropLeftLine, {}) }), SP_JSX.jsx("div", { className: "serial", children: index }), SP_JSX.jsx("div", { className: "address", children: address }), SP_JSX.jsx("div", { className: `value ${itemNumValue !== previewNumValue ? 'difference' : ''}`, children: value }), SP_JSX.jsx('span', { role:'button','aria-label':'Address actions',title:'X · Address actions',
          onClick:(e)=>{e.stopPropagation();onActions()},
          style:{fontSize:15,padding:'0 2px',cursor:'pointer',color:'#ddd'},children:'⋯' })] }) }));
});
AddressItem.displayName = 'AddressItem';
const AddressList = (props) => {
    const previewNumValue = Number(props.previewView);
    const [activeIndex, setActiveIndex] = SP_REACT.useState(-1);
    const [isHover, setIsHover] = SP_REACT.useState(false);
    const { data, onRefresh } = props;
    const onRefreshRef = SP_REACT.useRef(onRefresh);
    const hasData = Boolean(data && data.length > 0);
    const Data = SP_REACT.useMemo(() => {
        if (!data || data.length === 0) {
            return [];
        }
        const currentPage = props.page || 1;
        const startIndex = (currentPage - 1) * NUMBER_RESULTS_PRE_PAGE;
        const endIndex = startIndex + NUMBER_RESULTS_PRE_PAGE;
        return data.slice(startIndex, endIndex);
    }, [data, props.page]);
    const ActiveIndex = SP_REACT.useMemo(() => {
        if (!Data || activeIndex < 0 || activeIndex >= Data.length) {
            return -1;
        }
        return activeIndex;
    }, [Data, activeIndex]);
    SP_REACT.useEffect(() => {
        let timerId;
        if (hasData) {
            timerId = window.setInterval(() => {
                onRefreshRef.current();
            }, 1e3);
        }
        return () => {
            if (timerId) {
                window.clearInterval(timerId);
            }
        };
    }, [hasData]);
    const handleDirection = (event) => {
        const button = event.detail.button;
        if (button === GamepadButton$1.DIR_LEFT || button === GamepadButton$1.DIR_RIGHT) {
            const candidate = props.page + (button === GamepadButton$1.DIR_RIGHT ? 1 : -1);
            if (candidate < 1 || candidate > props.maxPage)
                return false;
            if (props.setPage(candidate)) {
                PlaySound(ActionSoundEffects.DigitRollerTyping);
                return true;
            }
            return false;
        }
        if (button === GamepadButton$1.DIR_UP) {
            if (ActiveIndex > 0) {
                PlaySound(ActionSoundEffects.DigitRollerTyping);
            }
        }
        else if (ActiveIndex !== Data.length - 1) {
            PlaySound(ActionSoundEffects.DigitRollerTyping);
        }
        return false;
    };
    const renderGuide = () => {
        return (SP_JSX.jsxs("div", { className: "address-list-guide", children: [SP_JSX.jsx("div", { className: "pagination", children: SP_JSX.jsxs("div", { children: [props.page, "/", props.maxPage] }) }), SP_JSX.jsxs("div", { className: "guide", children: [props.maxPage > 1 && (SP_JSX.jsxs(SharedDpad, { left: true, right: true, children: [SP_JSX.jsx("div", { children: Trans('ACTION_PREV_PAGE', 'Prev') }), SP_JSX.jsx("div", { children: Trans('ACTION_NEXT_PAGE', 'Next') })] })), SP_JSX.jsx(SharedDpad, { up: true, down: true, children: SP_JSX.jsx("div", { children: Trans('ACTION_MOVE', 'Move') }) }), SP_JSX.jsx(SharedButtons, { a: true, children: SP_JSX.jsx("div", { children: Trans('ACTION_CHANGE_VALUE', 'Change') }) })] })] }));
    };
    return (SP_JSX.jsxs(DFL.Focusable, { noFocusRing: true, "flow-children": "column", onGamepadDirection: handleDirection, onGamepadFocus: () => {
            setIsHover(true);
        }, onGamepadBlur: () => {
            setIsHover(false);
        }, children: [SP_JSX.jsx("style", { children: `
        .address-list {
          padding: 0;
          display: flex;
          flex-direction: column;
          
          > .address-list-guide {
            display: none;
            gap: 10px;
            position: fixed;
            height: 26px;
            width: 292px;
            right: 0;
            bottom: 0;
            padding: 0 4px;
            background-color: #32373d;
            color: white;
            z-index: 5;
            overflow: hidden;
            > .pagination {
              flex-shrink: 0;
              display: flex;
              align-items: center;
              > div {
                height: 20px;
                width: 32px;
                display: flex;
                justify-content: center;
                align-items: center;
                border-radius: 2px;
                color: #23262e;
                background-color: white;
                font-size: 12px;
              }
            }
            > .guide {
              flex: 1;
              display: flex;
              align-items: center;
              justify-content: center;
              gap: 16px;
            }
          }
          
          > .address-list-content {
            display: flex;
            flex-direction: column;
          
            > .address-item-wrap {
              padding: 0;
              display: flex;
              flex-direction: column;
              gap: 2px;
              scroll-margin: 0;
  
              > .address-item {
                margin: 0 -16px;
                padding: 0 16px;
                height: 18px;
                overflow: hidden;
                display: flex;
                align-items: center;
                gap: 4px;
                background-color: rgba(255, 255, 255, 0);
                position: relative;
                font-size: 12px;
                font-family: monospace;
                
                > .cursor {
                  display: flex;
                  height: 18px;
                  width: 16px;
                  font-size: 16px;
                  align-items: center;
                  justify-content: center;
                  position: absolute;
                  color: white;
                  z-index: 1;
                  transition: all .175s cubic-bezier(0.17, 0.45, 0.14, 0.83);
                  opacity: 0;
                  
                  &.left {
                    left: 0;
                    transform: translateX(-8px);
                  }
                  &.right {
                    right: 0;
                    transform: translateX(8px);
                  }
                }
             
                > .serial {
                  height: 15px;
                  width: 15px;
                  display: flex;
                  justify-content: center;
                  align-items: center;
                  font-size: 10px;
                  overflow: hidden;
                  background-color: rgba(255, 255, 255, 0.15);
                  border-radius: 2px;
                  color: #777;
                }
                > .address {
                  flex-shrink: 0;
                }
                > .value {
                  flex: 1;
                  text-align: right;
                  color: #6bcc62;
                  white-space: nowrap;
                  overflow: hidden;
                  text-overflow: ellipsis;
    
                  &.difference {
                    color: #f0ad4e;
                  }
                }
                
                &.active {
                  > .serial {
                    color: #23262e;
                    background-color: white;
                  }
                  > .address {
                    color: white;
                  }
                  > .cursor {
                    opacity: 1;
                    transform: translateX(0);
                  }
                }
              }
            }
          }
          &.focused {
            > .address-list-guide {
              display: flex;
            }
          }
        }

        /* Native Steam focus can be represented by .gpfocus rather than browser :focus. */
        .address-list .address-item-wrap.gpfocus > .address-item,
        .address-list .address-item-wrap:focus-within > .address-item {
          background-color: rgba(66, 155, 207, 0.28);
          box-shadow: inset 0 0 0 1px rgba(110, 206, 255, 0.9);
        }
        .address-list .address-item-wrap.gpfocus > .address-item > .serial,
        .address-list .address-item-wrap:focus-within > .address-item > .serial {
          color: #23262e;
          background-color: white;
        }
      ` }), SP_JSX.jsxs("div", { className: `address-list ${props.data.length > 0 ? 'focused' : ''}`, children: [props.isFullscreen && renderGuide(), SP_JSX.jsxs("div", { className: "address-list-content", children: [Data.map((item, index) => {
                                const absoluteIndex = index + (props.page - 1) * NUMBER_RESULTS_PRE_PAGE;
                                return (SP_JSX.jsx(AddressItem, { item: item, index: absoluteIndex + 1, isActive: ActiveIndex === index, previewNumValue: previewNumValue, onFocus: () => setActiveIndex(index), onBlur: () => setActiveIndex(current => current === index ? -1 : current), onSelect: () => props.onSelectItem(absoluteIndex), onActions: () => props.onActions?.(absoluteIndex, item), isAutoFocus: isHover && index === ActiveIndex }, item[0]));
                            }), SP_JSX.jsx("div", { style: {
                                    height: '48px',
                                    marginBottom: '-48px',
                                    pointerEvents: 'none',
                                    flexShrink: 0,
                                } })] })] })] }));
};

const ScanResults = (props) => {
    const globalStateSnap = useSnapshot(globalState);
    const [liveEnabled,setLiveEnabled]=SP_REACT.useState(true);
    const refreshRef=SP_REACT.useRef(props.onRefreshValues);
    refreshRef.current=props.onRefreshValues;
    const visibleCount=globalStateSnap.results?.List?.length||0;
    SP_REACT.useEffect(()=>{
        if(!liveEnabled||!visibleCount||globalStateSnap.loading)return;
        let disposed=false,inFlight=false;
        const poll=async()=>{
            if(disposed||inFlight||globalState.loading||(typeof document!=='undefined'&&document.hidden))return;
            inFlight=true;
            try{await refreshRef.current();}catch(error){console.warn('Live scan preview unavailable',error);}
            finally{inFlight=false;}
        };
        const timer=setInterval(()=>void poll(),1500);
        return()=>{disposed=true;clearInterval(timer);};
    },[liveEnabled,visibleCount,globalStateSnap.loading,globalStateSnap.game?.appid]);
    const containerStyle = {
        display: 'flex',
        flexDirection: 'column',
        transition: 'background-color .32s cubic-bezier(0.17, 0.45, 0.14, 0.83)',
        paddingBlock: 0,
    };
    const checkInput = () => {
        if (!globalState.changeValue) {
            PlaySound(ActionSoundEffects.DigitRollerOut);
            return;
        }
        const invalid = !IsValueValid(globalState.changeValue, globalState.scanType);
        globalState.changeValueError = invalid;
        if (invalid) {
            PlaySound(ActionSoundEffects.DigitRollerError);
        }
        else {
            PlaySound(ActionSoundEffects.DigitRollerOut);
        }
    };
    const onChangeValue = (value) => {
        globalState.changeValue = value;
    };
    const handleChangeItemValue = async (index) => {
        if (globalState.changeValueError) {
            return;
        }
        props.onChangeValues(globalState.changeValue, index);
    };
    const handleChangeAllValues = async () => {
        if (!globalState.results || globalState.results.List.length === 0) {
            return;
        }
        if (globalState.changeValueError) {
            return;
        }
        props.onChangeValues(globalState.changeValue);
    };
    const handleRefreshValues = async () => {
        if (!globalState.results || globalState.results.List.length === 0) {
            return;
        }
        props.onRefreshValues();
    };
    if (!globalStateSnap.results) {
        return SP_JSX.jsx(SP_JSX.Fragment, {});
    }
    const renderPagination = () => {
        return (SP_JSX.jsx("div", { className: "pagination", children: SP_JSX.jsxs("div", { children: [globalStateSnap.results_page, "/", globalStateSnap.results_max_page] }) }));
    };
    return (SP_JSX.jsxs("div", { style: containerStyle, children: [SP_JSX.jsx("style", { children: `
        .scan-results-header {
          display: flex;
          overflow: hidden;
          flex-wrap: nowrap;
          font-size: 14px;
          line-height: 20px;
          height: 20px;
          color: #dcdedf;
          max-width: 100%;
          align-items: center;
          padding: 8px 0;
          position: relative;
          
          &:after {
            content: "";
            position: absolute;
            left: 0;
            right: 0;
            bottom: -0.5px;
            height: 1px;
            background: rgba(255, 255, 255, .1);
          }
          
          > .pagination {
            flex-shrink: 0;
            display: flex;
            align-items: center;
            padding-right: 8px;
            > div {
              height: 20px;
              width: 32px;
              display: flex;
              justify-content: center;
              align-items: center;
              border-radius: 2px;
              color: #23262e;
              background-color: white;
              font-size: 12px;
            }
          }
          
          > .scan-results-found {
            flex-shrink: 0;
            display: flex;
            align-items: center;
            gap: 4px;
            
            > b {
              font-weight: normal;
              color: #f0ad4e;
            }
            
            &.changeable > b {
              color: #6bcc62;
            }
            &.zero > b {
              color: #f27481;
            }
          }
          
          > .scan-results-action {
            flex-shrink: 0;
            margin-left: auto;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            > .btn-change-all {
              height: 20px !important;
              padding: 0 8px !important;
              font-size: 12px !important;
              min-width: 0 !important;
            }
          }
          
          > .scan-results-details {
            margin-left: auto;
            display: flex;
            align-items: center;
            justify-content: flex-end;
            overflow: hidden;
            gap: 4px;
            font-size: 10px;
            color: #969696;
            font-style: italic;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
          }
        }
      ` }), SP_JSX.jsxs("div", { className: "scan-results-header", children: [globalStateSnap.footerLegendVisible &&
                        globalStateSnap.results.List.length > 0 &&
                        renderPagination(), SP_JSX.jsxs("div", { className: `scan-results-found ${globalStateSnap.results.List.length > 0 ? 'changeable' : globalStateSnap.results.Count === 0 ? 'zero' : ''}`, children: [Trans('FOUND', 'Found'), SP_JSX.jsx("b", { children: globalStateSnap.results.Count })] }), globalStateSnap.results.List.length > 1 ? (SP_JSX.jsx("div", { className: "scan-results-action", children: SP_JSX.jsx(DFL.DialogButton, { className: "btn-change-all", onClick: handleChangeAllValues, children: Trans('ACTION_CHANGE_ALL_VALUES', 'Change all') }) })) : (globalStateSnap.results.Time && (SP_JSX.jsxs("div", { className: "scan-results-details", children: ["time", SP_JSX.jsx("span", { children: globalStateSnap.results.Time })] })))] }), globalStateSnap.results.List.length > 0 && (SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DigitRoller, { onNavigationButton: props.onNavigationButton, value: globalStateSnap.changeValue, type: globalStateSnap.scanType, onChange: onChangeValue, onEnter: () => {
                        PlaySound(ActionSoundEffects.DigitRollerIn);
                    }, onLeave: checkInput, isError: globalStateSnap.changeValueError, showType: true, theme: {
                        background: '#6bcc62',
                        foreground: '#274a23',
                    }, isFullscreen: globalStateSnap.footerLegendVisible }) })), globalStateSnap.results.List.length>0&&SP_JSX.jsx(DFL.PanelSectionRow,{children:SP_JSX.jsx(DFL.DialogButton,{style:{minHeight:25,height:25,padding:'2px 8px',fontSize:11,width:'100%'},onClick:()=>setLiveEnabled(enabled=>!enabled),children:`Live values: ${liveEnabled?'ON':'OFF'} · ${liveEnabled?'refresh every ~1.5s':'snapshot only'}`})}), SP_JSX.jsx(AddressList, { data: globalStateSnap.results.List, page: globalStateSnap.results_page, maxPage: globalStateSnap.results_max_page, setPage: $globalState.setResultsCurrentPage, onSelectItem: handleChangeItemValue, onActions: (index, item) => props.onOpenAddressActions?.({ index, address: /^0x/i.test(item[0]) ? item[0] : `0x${item[0]}`, value: item[1], type: globalStateSnap.scanType, appid: globalStateSnap.game?.appid ?? 0, pid: globalStateSnap.process?.PID ?? 0 }), previewView: globalStateSnap.changeValue, onRefresh: handleRefreshValues, isFullscreen: !globalStateSnap.footerLegendVisible })] }));
};

function SwitchButtons(props) {
    const [isHover, setIsHover] = SP_REACT.useState(false);
    const containerStyle = {
        display: 'flex',
        padding: '8px 16px',
        margin: '0 -16px',
        transition: 'background-color .32s cubic-bezier(0.17, 0.45, 0.14, 0.83)',
        backgroundColor: props.focusable ? (isHover ? '#32373d' : 'transparent') : 'transparent',
        ...(props.disabled ? { opacity: 0.5 } : {}),
        ...(props.vertical ? { flexDirection: 'column', gap: '1px' } : {}),
    };
    return (SP_JSX.jsx(DFL.Focusable, { "flow-children": props.vertical ? "column" : "row", style: containerStyle, navEntryPreferPosition: props.vertical
            ? NavEntryPositionPreferences.MAINTAIN_Y
            : NavEntryPositionPreferences.MAINTAIN_X, onGamepadFocus: () => {
            setIsHover(true);
        }, onGamepadBlur: () => {
            setIsHover(false);
        }, className: `switch-buttons ${props.vertical ? 'vertical' : ''}`, children: props.options.map((option, index) => {
            const isSelected = props.selected === option.value;
            const isFirst = index === 0;
            const isLast = index === props.options.length - 1;
            const verticalStyles = {
                borderLeft: '2px solid transparent',
                ...(isSelected ? { borderLeftColor: 'white' } : { borderLeftColor: 'transparent' }),
                ...(isFirst && { borderRadius: '2px 2px 0 0' }),
                ...(isLast && { borderRadius: '0 0 2px 2px' }),
            };
            const horizontalStyles = {
                borderBottom: '2px solid transparent',
                ...(isSelected ? { borderBottomColor: 'white' } : { borderBottomColor: 'transparent' }),
                ...(isFirst && { borderRadius: '2px 0 0 2px' }),
                ...(isLast && { borderRadius: '0 2px 2px 0' }),
            };
            return (SP_JSX.jsx(DFL.DialogButton, { disabled: isSelected || props.disabled, focusable: !isSelected && !props.disabled, onClick: () => props.onSelect(option.value), style: {
                    flex: '1',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    minWidth: 0,
                    fontSize: '10px',
                    borderRadius: 0,
                    padding: 0,
                    height: '30px',
                    ...(props.vertical
                        ? verticalStyles : horizontalStyles),
                    ...props.buttonStyle,
                }, children: option.label }, `${option.label}-${option.value}`));
        }) }));
}

const PanelContainer = (props) => {
    const containerRef = SP_REACT.useRef(null);
    SP_REACT.useEffect(() => {
        if (!containerRef.current) {
            return;
        }
        const root = containerRef.current.closest('[id^="quickaccess_content"]');
        if (!root) {
            return;
        }
        const wrap = root.querySelector(':scope > .Panel > div:last-child');
        if (wrap) {
            // 不改变root的 scroll-padding, 而是在这里抵消
            wrap.style.marginBottom = '-48px';
        }
        const resizeObserver = new ResizeObserver(entries => {
            if (entries.length > 0) {
                const { height } = entries[0].contentRect;
                if (height > 0) {
                    $globalState.updateRootContainerHeight(height);
                }
            }
        });
        resizeObserver.observe(root);
        return () => {
            resizeObserver.disconnect();
        };
    }, [containerRef]);
    return (SP_JSX.jsxs("div", { ref: containerRef, className: "reroll-panel-container", style: {
            width: '100%',
            overflowY: 'hidden',
            position: 'relative',
            display: props.hidden ? 'none' : '',
        }, children: [SP_JSX.jsx("style", { children: `
        .reroll-panel-container > div {
          margin-bottom: 0 !important;
        }
      ` }), props.children] }));
};

const ShowQRCodeModal = (url) => {
    DFL.showModal(SP_JSX.jsxs(DFL.ModalRoot, { children: [SP_JSX.jsx(QRCodeSVG, { style: { margin: '0 auto 1.5em auto' }, value: url, marginSize: 4, size: 256 }), SP_JSX.jsx("span", { style: { textAlign: 'center', wordBreak: 'break-word' }, children: url })] }), window);
};

const memo=SP_REACT.memo,useMemo=SP_REACT.useMemo,useState=SP_REACT.useState,useEffect=SP_REACT.useEffect;
const Focusable=DFL.Focusable,DialogButton=DFL.DialogButton,TextField=DFL.TextField,Marquee=DFL.Marquee;
const ProcessItem = memo(({ item, index, isActive, isSelected, onFocus, onBlur, onSelect, onCancel, }) => {
    return (SP_REACT.createElement(Focusable, { key: index, className: `process-item ${isActive ? 'active' : ''} ${isSelected ? 'selected' : ''}`, style: isActive ? { backgroundColor: 'rgba(74, 149, 214, .32)', borderColor: 'rgba(148, 201, 247, .82)' } : isSelected ? { backgroundColor: 'rgba(107, 204, 98, .10)' } : undefined, onGamepadFocus: onFocus, onGamepadBlur: onBlur, onOKButton: onSelect, onCancelButton: onCancel },
        SP_REACT.createElement("div", { className: "cursor left" },
            SP_REACT.createElement(RiArrowDropRightLine, null)),
        SP_REACT.createElement("div", { className: "cursor right" },
            SP_REACT.createElement(RiArrowDropLeftLine, null)),
        SP_REACT.createElement("div", { className: "process-item-pid" }, item.PID),
        SP_REACT.createElement("div", { className: "process-item-name" },
            SP_REACT.createElement(Marquee, null, item.Comm)),
        SP_REACT.createElement("div", { className: "process-item-mem" }, rpProcessMemory(item.RSS))));
}, (prev, next) => {
    return (prev.item.PID === next.item.PID && prev.item.RSS === next.item.RSS &&
        prev.isActive === next.isActive &&
        prev.isSelected === next.isSelected);
});
ProcessItem.displayName = 'ProcessItem';
// RSS from /proc/PID/stat is in 4 KiB pages.
function rpProcessMemory(pages) {
    const mib = (Number(pages) || 0) * 4096 / 1048576;
    return mib >= 1024 ? `${(mib / 1024).toFixed(1)} GB` : `${Math.round(mib)} MB`;
}
const RP_PROCESS_SORTS = [['pid', 'PID'], ['memory', 'Memory'], ['name', 'Name']];
let rpProcessSort = 'pid';
function rpSortProcesses(list, by) {
    const out = list.slice();
    if (by === 'memory') out.sort((a, b) => (Number(b.RSS) || 0) - (Number(a.RSS) || 0) || b.PID - a.PID);
    else if (by === 'name') out.sort((a, b) => String(a.Comm || '').localeCompare(String(b.Comm || ''), undefined, { sensitivity: 'base' }) || b.PID - a.PID);
    else out.sort((a, b) => b.PID - a.PID);
    return out;
}
const GameProcess = (props) => {
    const [processes, setProcesses] = useState([]);
    const [activePid, setActivePid] = useState(null);
    const [finderMode, setFinderMode] = useState('steam');
    const [filter, setFilter] = useState('');
    const [refresh, setRefresh] = useState(0);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [sortBy, setSortByState] = useState(rpProcessSort);
    const setSortBy = by => { rpProcessSort = by; setSortByState(by); };
    const visible = useMemo(() => rpSortProcesses(processes.filter(p => {
        const term = filter.trim().toLowerCase();
        return !term || String(p.PID).includes(term) || p.Comm?.toLowerCase().includes(term) || p.Command?.toLowerCase().includes(term);
    }), sortBy), [processes, filter, sortBy]);
    const ActiveProcess = useMemo(() => {
        return visible.find(p => p.PID === activePid) ?? null;
    }, [visible, activePid]);
    useEffect(() => {
        let isMounted = true;
        const load = async () => {
            if (props.game) {
                setLoading(true);
                setError('');
                try {
                    const procs = finderMode === 'steam'
                        ? await Backend.GetGameProcesses(props.game.appid)
                        : await Backend.GetRunningExecutables(props.game.appid);
                    if (isMounted) {
                        setProcesses(procs ?? []);
                        setActivePid(null);
                    }
                }
                catch (e) {
                    if (isMounted) {
                        setError(String(e));
                        setProcesses([]);
                    }
                }
                finally {
                    if (isMounted)
                        setLoading(false);
                }
            }
        };
        load();
        return () => {
            isMounted = false;
        };
    }, [props.game?.appid, finderMode, refresh]);
    useEffect(() => {
        let timer = null;
        let isMounted = true;
        const checkProcess = async () => {
            const hasProcess = await $globalState.autoSelectGameProcess();
            if (!hasProcess && isMounted) {
                timer = window.setTimeout(checkProcess, 2e3);
            }
        };
        checkProcess().then();
        return () => {
            isMounted = false;
            if (timer) {
                clearTimeout(timer);
            }
        };
    }, []);
    const renderProcessDetail = () => {
        const proc = ActiveProcess ?? props.process;
        return (SP_REACT.createElement("div", { className: "process-detail" },
            SP_REACT.createElement("div", { className: "process-detail-row" },
                SP_REACT.createElement("label", null, "AppID"),
                SP_REACT.createElement("div", null, props.game?.appid ?? '-')),
            SP_REACT.createElement("div", { className: "process-detail-row" },
                SP_REACT.createElement("label", null, "PID"),
                SP_REACT.createElement("div", { style: {
                        ...(props.process?.PID === proc?.PID ? { color: '#6bcc62' } : {}),
                    } }, proc?.PID ?? '-')),
            SP_REACT.createElement("div", { className: "process-detail-command" }, proc?.Command)));
    };
    return (SP_REACT.createElement("div", { style: {
            height: `${(!props.isFullscreen ? 440 : 480) - 47 - 34 - 10}px`,
            display: 'flex',
            flexDirection: 'column',
        } },
        SP_REACT.createElement("style", null, `
        .process-detail {
          padding-top: 4px 0;
          flex-shrink: 0;
          border-top: 1px solid rgba(255, 255, 255, 0.1);
          > .process-detail-row {
            display: flex;
            align-items: center;
            height: 24px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
            font-size: 12px;
            > div {
              margin-left: auto;
              color: white;
            }
          }
          > .process-detail-command {
            display: -webkit-box;
            -webkit-box-orient: vertical;
            -webkit-line-clamp: 4;
            word-break: break-all;
            line-height: 15px;
            height: 61px;
            font-size: 12px;
            color: #b8bcbf;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
            padding: 4px 0;
            overflow: hidden;
          }
        }
        .processes {
          width: 100%;
          flex: 1;
          padding: 4px 0;
          display: flex;
          flex-direction: column;
          gap: 2px;
        }
        /* Flat selectors for Steam's Chromium/Decky webview compatibility. */
        .processes .process-item {
          display: flex;
          box-sizing: border-box;
          width: 100%;
          min-height: 24px;
          flex-shrink: 0;
          gap: 6px;
          font-size: 12px;
          align-items: center;
          margin: 0;
          padding: 0 19px;
          position: relative;
          border-radius: 4px;
          border: 1px solid transparent;
          background-color: transparent;
          transition: background-color .12s ease, border-color .12s ease;
        }
        .processes .process-item.active,
        .processes .process-item:focus,
        .processes .process-item:focus-within {
          background-color: rgba(74, 149, 214, .32) !important;
          border-color: rgba(148, 201, 247, .82) !important;
        }
        .processes .process-item.selected:not(.active) {
          background-color: rgba(107, 204, 98, .10);
          border-left-color: #6bcc62;
        }
        .processes .process-item .cursor {
          display: flex;
          height: 20px;
          width: 17px;
          font-size: 16px;
          align-items: center;
          justify-content: center;
          position: absolute;
          color: white;
          z-index: 1;
          opacity: 0;
          transition: opacity .12s ease;
        }
        .processes .process-item .cursor.left { left: 1px; }
        .processes .process-item .cursor.right { right: 1px; }
        .processes .process-item.active .cursor,
        .processes .process-item:focus-within .cursor,
        .processes .process-item:focus .cursor { opacity: 1; }
        .processes .process-item .process-item-pid { flex-shrink: 0; }
        .processes .process-item .process-item-name { flex: 1; min-width: 0; overflow: hidden; }
        .processes .process-item .process-item-mem { flex-shrink: 0; font-size: 10px; opacity: .7; padding-left: 6px; }
        .processes .process-item.selected .process-item-pid,
        .processes .process-item.selected .process-item-name { color: #80d77b; }
      `),
        SP_REACT.createElement(Focusable, { className: "rp-process-finder-options", "flow-children": "row", navEntryPreferPosition: 2, noFocusRing: true, style: { display: 'grid', gridTemplateColumns: '1fr 1fr 64px', gap: 5, marginBottom: 4 } },
            SP_REACT.createElement(DialogButton, { onClick: () => setFinderMode('steam'), "aria-pressed": finderMode === 'steam', style: { fontSize: 11, minWidth: 0, padding: '3px 1px', height: 30 } }, "Steam game"),
            SP_REACT.createElement(DialogButton, { onClick: () => setFinderMode('all'), "aria-pressed": finderMode === 'all', style: { fontSize: 11, minWidth: 0, padding: '3px 1px', height: 30 } }, "Executables"),
            SP_REACT.createElement(DialogButton, { onClick: () => setRefresh(n => n + 1), style: { fontSize: 11, minWidth: 0, padding: '3px 1px', height: 30 } }, "Refresh")),
        SP_REACT.createElement(Focusable, { className: "rp-process-sort", "flow-children": "row", noFocusRing: true, style: { display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 5, marginBottom: 4 } },
            ...RP_PROCESS_SORTS.map(([id, label]) => SP_REACT.createElement(DialogButton, { key: id, onClick: () => setSortBy(id), "aria-pressed": sortBy === id,
                style: { fontSize: 11, minWidth: 0, padding: '2px 1px', height: 26, ...(sortBy === id ? { background: 'rgba(74,149,214,.45)' } : {}) } },
                `${sortBy === id ? '▼ ' : ''}${label}`))),
        finderMode === 'all' && SP_REACT.createElement("div", { style: { marginBottom: 3 } },
            SP_REACT.createElement(TextField, { value: filter, onChange: e => setFilter(e.target.value), placeholder: "Filter name or PID", style: { fontSize: 12, minHeight: 28 } })),
        SP_REACT.createElement("div", { style: { fontSize: 10, opacity: .7, marginBottom: 2 } }, error || (loading ? 'Finding executables…'
            : finderMode === 'steam' && !visible.length ? 'No process found for this Steam game yet. If it is running, Refresh, or pick it in Executables (newest first).'
            : `${visible.length} process${visible.length === 1 ? '' : 'es'} · sorted by ${sortBy === 'pid' ? 'PID (newest first)' : sortBy === 'memory' ? 'memory (largest first)' : 'name'} · A to select`)),
        SP_REACT.createElement(Focusable, { className: "processes", "flow-children": "column", noFocusRing: true, style: { minHeight: 0, overflowY: 'auto', overscrollBehavior: 'contain' } }, visible.map((proc, index) => (SP_REACT.createElement(ProcessItem, { key: proc.PID, item: proc, index: index, isActive: proc.PID === activePid, isSelected: proc.PID === props.process?.PID, onFocus: () => setActivePid(proc.PID), onBlur: () => setActivePid(current => current === proc.PID ? null : current), onSelect: () => $globalState.selectGameProcess(proc.PID), onCancel: () => $globalState.navigation(InternalRouting.Main) })))),
        renderProcessDetail(),
        SP_REACT.createElement("div", null,
            SP_REACT.createElement("div", { style: { fontSize: 10, opacity: .68, lineHeight: '14px' } }, finderMode === 'steam' ? 'Original Reroll process finder' : 'Running Deck executables · choosing a new PID resets its scan'),
            SP_REACT.createElement(DialogButton, { onClick: () => ShowQRCodeModal('https://github.com/kayon/decky-reroll/issues'), onCancelButton: () => $globalState.navigation(InternalRouting.Main), style: {
                    paddingBlock: 0,
                    height: '30px',
                    fontSize: '12px',
                } }, Trans('REPORT_ISSUE', 'Report an issue')))));
};

// The saved slider belongs to the compatibility UI. Unified Find shows 1–99.
const classicFindSettings = () => Boolean(window.__RP_COMPAT_CLASSIC_FIND__);
const DEFAULT_RESULTS_THRESHOLD = 40;
const DEFAULT_SCAN_OPTION = ScanOptions.FloatRounded;
const initialSettings = {
    ResultsThreshold: MIN_RESULTS_THRESHOLD,
    ScanOption: ScanOptions.FloatUnrounded,
    HasAcceptedDisclaimer: false,
};
const settings = proxy({ ...initialSettings });
const $settings = {
    async init() {
        settings.ResultsThreshold = (await Backend.GetSetting('ResultsThreshold', DEFAULT_RESULTS_THRESHOLD));
        settings.ScanOption = (await Backend.GetSetting('ScanOption', DEFAULT_SCAN_OPTION));
        settings.HasAcceptedDisclaimer = (await Backend.GetSetting('HasAcceptedDisclaimer', false));
        await Backend.SetRenderResultsThreshold(classicFindSettings() ? settings.ResultsThreshold : MAX_RESULTS_THRESHOLD);
    },
    async setResultsThreshold(value) {
        if (value !== settings.ResultsThreshold) {
            settings.ResultsThreshold = value;
            await Backend.SetRenderResultsThreshold(classicFindSettings() ? settings.ResultsThreshold : MAX_RESULTS_THRESHOLD);
            await Backend.SetSetting('ResultsThreshold', settings.ResultsThreshold);
        }
    },
    async setScanOption(value) {
        if (value !== settings.ScanOption) {
            settings.ScanOption = value;
            await Backend.SetSetting('ScanOption', settings.ScanOption);
        }
    },
    async acceptDisclaimer() {
        if (!settings.HasAcceptedDisclaimer) {
            settings.HasAcceptedDisclaimer = true;
            await Backend.SetSetting('HasAcceptedDisclaimer', true);
        }
    }
};

const Settings = () => {
    const globalStateSnap = useSnapshot(globalState);
    const snap = useSnapshot(settings);
    const [resultsThreshold, setResultsThreshold] = SP_REACT.useState(snap.ResultsThreshold);
    const [scanOption, setScanOption] = SP_REACT.useState(snap.ScanOption);
    const latestRef = SP_REACT.useRef({ resultsThreshold, scanOption });
    const canReset = (classicFindSettings() && resultsThreshold !== DEFAULT_RESULTS_THRESHOLD) || scanOption !== DEFAULT_SCAN_OPTION;
    SP_REACT.useEffect(() => {
        setResultsThreshold(snap.ResultsThreshold);
        setScanOption(snap.ScanOption);
    }, [snap.ResultsThreshold, snap.ScanOption]);
    SP_REACT.useEffect(() => {
        latestRef.current = { resultsThreshold, scanOption };
    }, [resultsThreshold, scanOption]);
    SP_REACT.useEffect(() => {
        return () => {
            if (latestRef.current.resultsThreshold !== settings.ResultsThreshold) {
                $settings.setResultsThreshold(latestRef.current.resultsThreshold);
            }
            if (latestRef.current.scanOption !== settings.ScanOption) {
                $settings.setScanOption(latestRef.current.scanOption);
            }
        };
    }, []);
    const handleResetDefault = () => {
        if (classicFindSettings()) setResultsThreshold(DEFAULT_RESULTS_THRESHOLD);
        setScanOption(DEFAULT_SCAN_OPTION);
    };
    return (SP_JSX.jsx(DFL.Focusable, { autoFocus: true, noFocusRing: true, onCancelButton: () => {
            $globalState.navigation(InternalRouting.Main);
        }, style: {
            padding: 0,
        }, children: SP_JSX.jsxs(DFL.PanelSection, { title: Trans('SETTINGS', 'Settings'), children: [classicFindSettings() && SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.SliderField, { label: `${Trans('RESULTS_THRESHOLD', 'Results threshold')}`, notchCount: 4, notchLabels: [
                            {
                                notchIndex: 0,
                                label: `${MIN_RESULTS_THRESHOLD}`,
                                value: MIN_RESULTS_THRESHOLD,
                            },
                            {
                                notchIndex: 1,
                                label: '40',
                                value: 40,
                            },
                            {
                                notchIndex: 2,
                                label: '70',
                                value: 70,
                            },
                            {
                                notchIndex: 3,
                                label: `${MAX_RESULTS_THRESHOLD}`,
                                value: MAX_RESULTS_THRESHOLD,
                            },
                        ], notchTicksVisible: false, showValue: true, value: resultsThreshold, resetValue: DEFAULT_RESULTS_THRESHOLD, step: 1, min: MIN_RESULTS_THRESHOLD, max: MAX_RESULTS_THRESHOLD, onChange: setResultsThreshold }) }), SP_JSX.jsxs(DFL.PanelSectionRow, { children: [SP_JSX.jsx("div", { style: {
                                fontSize: '16px',
                                lineHeight: '20px',
                                color: '#dcdedf',
                                padding: '8px 0 0',
                            }, children: Trans('SCAN_OPTION_FLOAT', 'Floating Point Options') }), SP_JSX.jsx(SwitchButtons, { vertical: true, options: [
                                {
                                    label: Trans('SCAN_OPTION_FLOAT_UNROUNDED', 'Unrounded'),
                                    value: ScanOptions.FloatUnrounded,
                                },
                                {
                                    label: Trans('SCAN_OPTION_FLOAT_ROUNDED', 'Rounding (Nearest)'),
                                    value: ScanOptions.FloatRounded,
                                },
                                {
                                    label: Trans('SCAN_OPTION_FLOAT_EXTREME', 'Rounding (Extreme)'),
                                    value: ScanOptions.FloatExtreme,
                                },
                                {
                                    label: Trans('SCAN_OPTION_FLOAT_TRUNCATED', 'Truncated'),
                                    value: ScanOptions.FloatTruncated,
                                },
                            ], selected: scanOption, onSelect: setScanOption, buttonStyle: {
                                fontSize: '12px',
                                height: '30px',
                                flexBasis: '30px',
                            } })] }), SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.ButtonItem, { layout: "below", disabled: !canReset, onClick: handleResetDefault, children: Trans('RESET_DEFAULT', 'Reset to Default') }) }), SP_JSX.jsxs("div", { style: {
                        width: '100%',
                        fontSize: '10px',
                        color: '#FFFFFF5F',
                        margin: '8px 0',
                        textAlign: 'right',
                    }, children: ["Core: v", globalStateSnap.version] })] }) }));
};

const styles = {
    fontSize: '14px',
};
const Disclaimer = (props) => {
    const [countdown, setCountdown] = SP_REACT.useState(5);
    const [canAgree, setCanAgree] = SP_REACT.useState(false);
    SP_REACT.useEffect(() => {
        if (countdown <= 0) {
            setCanAgree(true);
            return;
        }
        const timer = setInterval(() => {
            setCountdown(prev => prev - 1);
        }, 1000);
        return () => clearInterval(timer);
    }, [countdown]);
    return (SP_JSX.jsx(PanelContainer, { children: SP_JSX.jsxs(DFL.PanelSection, { title: Trans('TERMS_OF_USE_DISCLAIMER', 'Terms of Use & Disclaimer'), children: [SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.Field, { childrenLayout: "below", focusable: true, children: SP_JSX.jsx("div", { style: styles, dangerouslySetInnerHTML: {
                                __html: Trans('DISCLAIMER_REROLL', '<b>Malory</b> is a general-purpose memory research tool. It is developed independently and does not contain any proprietary assets, copyrighted source code, or bypass mechanisms belonging to third-party game developers or publishers.'),
                            } }) }) }), SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.Field, { childrenLayout: "below", focusable: true, children: SP_JSX.jsx("div", { style: styles, dangerouslySetInnerHTML: {
                                __html: Trans('DISCLAIMER_ROOT', '<b>Root Access</b>: This plugin requires <b>Root privileges</b> for memory R/W operations. By proceeding, you grant the software full access to system process memory.'),
                            } }) }) }), SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.Field, { childrenLayout: "below", focusable: true, children: SP_JSX.jsx("div", { style: styles, dangerouslySetInnerHTML: {
                                __html: Trans('DISCLAIMER_AS_IS', '<b>"AS IS" Basis</b>: This software is provided <b>"AS IS"</b> without warranty. The developer is not responsible for any system instability, data loss, or account-related issues.'),
                            } }) }) }), SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.Field, { childrenLayout: "below", focusable: true, children: SP_JSX.jsx("div", { style: styles, dangerouslySetInnerHTML: {
                                __html: Trans('DISCLAIMER_OFFLINE', '<b>Offline Use Only</b>: This tool is strictly for <b>Single-Player/Offline</b> environments. Use in online/multiplayer games is <b>STRICTLY PROHIBITED</b>.'),
                            } }) }) }), SP_JSX.jsx(DFL.PanelSectionRow, { children: SP_JSX.jsx(DFL.ButtonItem, { onClick: props.onAgree, disabled: !canAgree, layout: "below", children: canAgree ? Trans('AGREE', 'Agree') : `${Trans('AGREE', 'Agree')} (${countdown}s)` }) })] }) }));
};
export { $globalState, $settings, ActionSoundEffects, Backend, DialogButton, DigitRoller, Disclaimer, Focusable, GameProcess, InternalRouting, IsValueValid, Loading, Logger, PlaySound, ResolveAppIconURL, ScanResults, Settings, TextField, Trans, ValueTypeMap, ValueTypeOptions, ValueTypes, debug, error, globalState, settings, useEffect, useState };
