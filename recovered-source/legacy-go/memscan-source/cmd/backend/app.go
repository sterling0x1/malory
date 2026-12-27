package main

import (
	"time"

	"github.com/kayon/memscan"
	"github.com/kayon/memscan/deck"
	"github.com/kayon/memscan/scanner"
)

const (
	MinResultsThreshold = 10
	MaxResultsThreshold = 100
)

type App struct {
	scan                   *memscan.Memscan
	game                   *deck.Process
	value                  *scanner.Value
	renderResultsThreshold int
}

func (app *App) SetRenderResultsThreshold(value int) {
	if value >= MinResultsThreshold && value <= MaxResultsThreshold && value != app.renderResultsThreshold {
		app.renderResultsThreshold = value
	}
}

func (app *App) Clear() {
	app.scan.Reset()
	app.ResetScan()
}

func (app *App) ResetScan() {
	app.scan.Reset()
	app.value = nil
}

func (app *App) GetGameProcesses(appID int64) []*deck.Process {
	return deck.EnumGameProcesses(appID)
}

func (app *App) SelectGameProcess(appID int64, pid int) *deck.Process {
	if proc, _ := deck.NewProcess(pid); proc != nil {
		proc.AppID = appID
		app.game = proc
	}
	return app.game
}

func (app *App) AutoSelectGameProcess(appID int64) *deck.Process {
	if app.game == nil || (app.game.AppID != appID || !app.game.Alive()) {
		app.game = deck.FindGameWithAppID(appID)
	}
	return app.game
}

// FirstScan 在此之前调用 GameProcess
// 在UI中保存进程信息用于调试, 其它任何时候不再返回 Process
func (app *App) FirstScan(appID int64, value string, valueType scanner.Type, option scanner.Option) *Results {
	app.AutoSelectGameProcess(appID)
	if app.game == nil {
		return nil
	}
	app.scan.Reset()
	err := app.scan.Open(app.game)
	if err != nil {
		return nil
	}

	app.value = parseValue(value, valueType)

	if app.value == nil {
		return nil
	}

	app.value.WithOption(option)
	dur := app.scan.FirstScan(app.value)
	return app.render(dur)
}

func (app *App) NextScan(value string) *Results {
	if app.game == nil || app.value == nil {
		return nil
	}
	if app.scan.Rounds() < 1 {
		return nil
	}
	if app.scan.Count() == 0 {
		return app.render(0)
	}

	option := app.value.Option()
	app.value = parseValue(value, app.value.Type(), true)
	if app.value == nil {
		return app.render(0)
	}
	app.value.WithOption(option)

	dur := app.scan.NextScan(app.value)
	return app.render(dur)
}

func (app *App) UndoScan() *Results {
	if app.game == nil || app.value == nil {
		return nil
	}
	if app.scan.UndoScan() {
		return app.render(0)
	}
	return nil
}

func (app *App) ChangeValues(value string, indexes []int) *Results {
	if app.game == nil || app.value == nil {
		return nil
	}
	if app.scan.Count() == 0 || app.scan.Count() > app.renderResultsThreshold {
		return nil
	}

	app.value = parseValue(value, app.value.Type(), true)
	if app.value == nil {
		return nil
	}

	app.scan.ChangeResultsValues(indexes, app.value)
	return app.render(0)
}

func (app *App) RefreshValues() *Results {
	if app.game == nil || app.value == nil {
		return nil
	}
	if app.scan.Count() == 0 || app.scan.Count() > app.renderResultsThreshold {
		return nil
	}
	return app.render(0)
}

func (app *App) FuzzyStatus() memscan.FuzzyInfo { return app.scan.FuzzyStatus() }
func (app *App) FuzzySetBudget(mebibytes int) map[string]interface{} {
	if err := app.scan.FuzzySetBudget(mebibytes); err != nil {
		return map[string]interface{}{"Error": err.Error()}
	}
	return map[string]interface{}{"Ok": true, "MaxBytes": app.scan.FuzzyStatus().MaxBytes}
}
func (app *App) FuzzyCoverage(address string) map[string]interface{} {
	result, err := app.scan.FuzzyCoverage(address)
	if err != nil {
		return map[string]interface{}{"Error": err.Error()}
	}
	return map[string]interface{}{"Ok": true, "Coverage": result}
}

func (app *App) FuzzyFirstScan(appID int64, typ scanner.Type) *Results {
	app.AutoSelectGameProcess(appID)
	if app.game == nil {
		return &Results{Error: "No running Steam game process found"}
	}
	if err := app.scan.Open(app.game); err != nil {
		return &Results{Error: err.Error()}
	}
	app.value = parseValue("0", typ, true)
	if app.value == nil {
		return &Results{Error: "Unsupported value type"}
	}
	dur, err := app.scan.FuzzyFirstScan(typ)
	if err != nil {
		return &Results{Error: err.Error()}
	}
	return app.render(dur)
}

func (app *App) FuzzyApplyRange(valueRange string) *Results {
	if app.game == nil || app.value == nil {
		return &Results{Error: "No active scan"}
	}
	dur, err := app.scan.FuzzyApplyRange(valueRange)
	if err != nil {
		return &Results{Error: err.Error()}
	}
	return app.render(dur)
}

func (app *App) FuzzyNextScan(mode string) *Results {
	if app.game == nil || app.value == nil {
		return &Results{Error: "No active scan"}
	}
	dur, err := app.scan.FuzzyNextScan(mode)
	if err != nil {
		return &Results{Error: err.Error()}
	}
	return app.render(dur)
}

func (app *App) render(dur time.Duration) *Results {
	fuzzy := app.scan.FuzzyStatus()
	results := &Results{
		Fuzzy:   &fuzzy,
		Count:   app.scan.Count(),
		Round:   app.scan.Rounds(),
		CanUndo: app.scan.CanUndo(),
	}
	if dur > 0 {
		results.Time = dur.String()
	}
	if results.Count <= app.renderResultsThreshold {
		results.List = app.scan.RenderResults(app.value)
	}
	return results
}
