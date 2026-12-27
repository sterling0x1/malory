# Malory alpha.80 • Combined build

Install the Decky ZIP. The source ZIP includes the same runtime plus tests. Keep alpha.73 and back up your settings before testing. No emulator or game has been validated on physical Steam Deck hardware in this run.

## Feature coverage

| Area | Available in this build | Limits |
| --- | --- | --- |
| Layout | R3 or Fullscreen toggles a second pane. The active panel stays mounted. | Uses the Steam web view. Actual viewport, controller focus and overlay dismissal need hardware checks. The second pane needs at least 761 CSS pixels. |
| Find | L3 opens scan tools after binding. Save a search preset per game. Recent edits track up to eight changes during the binding. | Presets store search mode, type and digits locally. They never restore a PID or replay a write. |
| Results | Filter visible rows by value or address. Live refresh polls the current page every 1.5 seconds and pauses while editing. | Requires a pageable target and 1–99 results. Full snapshots may be expensive. Rewind discards newer steps. |
| PS2 and Xbox | With a fixed width select Known or refine using Exact, then choose Range, Rounded or % shift in scan tools. | Range includes both endpoints. Rounded f32 uses [n−0.5,n+0.5). Percentage compares against the magnitude of the previous nonzero value. −10 means a drop of 10% or more. |
| Scan slots | Save A or B before New scan, then Load to return. The slot stores candidates and the old comparison baseline. Current values come from the game. | PS2 and Xbox numeric scans only. Loads clear undo history. The 128, 256 or 512 MiB budget covers slot snapshots and candidate buffers only. Reset clears slots. |
| Inspect | Shared Memory routes use the proper target space. PS2 reads EE RAM through PINE. | Xbox and Mesen NES show details in the side pane. No new Xbox debugger. |
| Debug | Collapsible shared registers highlight changes from the preceding snapshot. PS2 Watch reports average hit rate. | Hit rate measures watch events. It is not a CPU profiler. Existing debugger and patch capabilities vary by adapter. |
| Library | Search All and shared lists. Y or the menu stars a shared row. Manage collection copies or merges saved-value JSON and can turn off all saved values for this game. | Shared keeper only for collection transfer and backup. PC, GBA, DS, PS1, PS2, Switch, Xbox and RetroArch use it. Excludes patch files and temporary freezes. Same target and game required. Max 500 imported entries and 262144 characters. |
| Recovery | A render failure offers Reopen Find or Reset. The system report checks catalog response and lists advertised capabilities. | The catalog does not test a live game. Restarted processes require fresh selection. Previous shared value files are stored beside each JSON file as .bak on the next save. |

## Validation

- The final bundle matched its source. All 87 JavaScript test files passed. Controller fixtures cover R3 and the new PS2 comparison and slot workflow.
- Chromium with mock Decky and mock PS2 data opened the 1280 × 800 workspace and returned to the 330-pixel panel. Exercised Find, slots, Debug, Inspect, Library and system details with no page exceptions.
- Python discovery before the last PS2 read change ran 1,081 tests. 873 passed, 85 skipped, 70 failed and 53 errored. All 123 unresolved names were in the alpha.73 baseline. Linux socket restrictions, process access failures and the missing Yama file affected the run. Other failures remain undiagnosed.
- After the last PS2 change all 24 focused Python tests passed, including a mocked PINE page read, game mismatch, bounds checks, numeric and slot tests, backup/import and freeze cleanup. The full suite was not rerun after that last change.
- Run npm test from the project root for both suites. Run npm ci inside ui and node ui/build.mjs --check from the root to check the bundle.

## Outstanding work

A universal watchpoint manager, conditional breakpoints, general instruction profiling, uniform patch preview across every adapter, lazy platform loading, automatic process reattachment after crashes and independent concurrent scan workers are outside this build. Advanced numeric comparisons and A/B snapshots are limited to the two listed engines. Existing platform-specific navigation remains in place.

## Physical Deck checklist

1. Open a game, bind it and toggle R3 twice. Check focus, B, the Steam overlay and reopening the panel.
2. Test PS2 or Xbox f32 Rounded on a known decimal. Save A, start another search, save B and reload A. Test the percentage refinement and rewind.
3. Check PS2 Memory with PINE enabled. Verify that changing games drops old selections. Compare the value with Find.
4. Copy a small saved-value collection and reimport it. Verify duplicate suppression, disabled new entries and the backup. Test Y favourites.
5. Check temporary freeze cleanup after Reset and that previously saved items are still listed.

## Unresolved cases from Python discovery

- `ERROR: test_a_copy_that_follows_the_ram_is_not_chosen (test_rmg_v0966.Layouts.test_a_copy_that_follows_the_ram_is_not_chosen)`
- `ERROR: test_auto_finds_every_width_and_refines (test_pc_engine_v0103.PcEngine.test_auto_finds_every_width_and_refines)`
- `ERROR: test_base_identity_and_regions (test_rpcs3_v0106.Location.test_base_identity_and_regions)`
- `ERROR: test_big_buffers_do_not_slow_finding_the_game (test_rmg_v0966.Speed.test_big_buffers_do_not_slow_finding_the_game)`
- `ERROR: test_block_list_nodes_in_a_big_heap_row (test_n64_jit_v0973.Live.test_block_list_nodes_in_a_big_heap_row)`
- `ERROR: test_cic6103_game_loads_its_boot_code_1_mib_lower (test_rmg_v0966.Layouts.test_cic6103_game_loads_its_boot_code_1_mib_lower)`
- `ERROR: test_clean_scan_with_no_matches_is_a_normal_zero (test_scan_coverage_v0960.CoverageTest.test_clean_scan_with_no_matches_is_a_normal_zero)`
- `ERROR: test_code_map_and_block_of_a_host_address (test_n64_jit_v0973.Live.test_code_map_and_block_of_a_host_address)`
- `ERROR: test_code_table_found (test_rpcs3_v0106.Debug.test_code_table_found)`
- `ERROR: test_every_layout (test_rmg_v0966.Layouts.test_every_layout)`
- `ERROR: test_exact_big_endian_refine_edit_and_undo (test_rpcs3_v0106.Find.test_exact_big_endian_refine_edit_and_undo)`
- `ERROR: test_explain_and_probe (test_n64_jit_v0973.Live.test_explain_and_probe)`
- `ERROR: test_falls_back_to_the_search_when_the_core_holds_no_pointer (test_rmg_v0966.Instant.test_falls_back_to_the_search_when_the_core_holds_no_pointer)`
- `ERROR: test_find_works_with_the_debugger_off (test_ppsspp_v0955.NoDebuggerTest.test_find_works_with_the_debugger_off)`
- `ERROR: test_finds_registers_cop0_pc_and_the_code_table (test_n64_cpu_v0969.CpuRecon.test_finds_registers_cop0_pc_and_the_code_table)`
- `ERROR: test_float_unknown_and_auto (test_rpcs3_v0106.Find.test_float_unknown_and_auto)`
- `ERROR: test_freeze_saved_values_and_browser (test_rpcs3_v0106.Find.test_freeze_saved_values_and_browser)`
- `ERROR: test_hardware_watch_names_ppu_thread (test_rpcs3_v0106.Debug.test_hardware_watch_names_ppu_thread)`
- `ERROR: test_interpreter_style_hit_gives_exact_instruction (test_rpcs3_v0106.Debug.test_interpreter_style_hit_gives_exact_instruction)`
- `ERROR: test_late_reply_does_not_answer_the_next_request (test_pine_resync_v0951.Resync.test_late_reply_does_not_answer_the_next_request)`
- `ERROR: test_live_edit_and_undo_through_the_cheat_engine (test_n64_live_v0974.Live.test_live_edit_and_undo_through_the_cheat_engine)`
- `ERROR: test_live_edit_in_code_with_a_writable_alias (test_rpcs3_v0106.Debug.test_live_edit_in_code_with_a_writable_alias)`
- `ERROR: test_live_edit_marks_the_code_change_table (test_n64_code_v0972.Live.test_live_edit_marks_the_code_change_table)`
- `ERROR: test_live_edit_outside_compiled_code_is_refused (test_rpcs3_v0106.Debug.test_live_edit_outside_compiled_code_is_refused)`
- `ERROR: test_live_edit_redirects_compiled_chunk_to_the_interpreter (test_rpcs3_v0106.Debug.test_live_edit_redirects_compiled_chunk_to_the_interpreter)`
- `ERROR: test_live_nop_holds_on_paths_that_skip_the_redirect (test_rpcs3_v0106.Debug.test_live_nop_holds_on_paths_that_skip_the_redirect)`
- `ERROR: test_partial_scan_reports_its_coverage (test_scan_coverage_v0960.CoverageTest.test_partial_scan_reports_its_coverage)`
- `ERROR: test_patch_saved_to_rpcs3_files_and_other_entries_kept (test_rpcs3_v0106.Debug.test_patch_saved_to_rpcs3_files_and_other_entries_kept)`
- `ERROR: test_pcsx2_v0100 (unittest.loader._FailedTest.test_pcsx2_v0100)`
- `ERROR: test_pine_raw_and_big_endian_reads (test_rpcs3_v0106.Location.test_pine_raw_and_big_endian_reads)`
- `ERROR: test_poke_without_a_scan_and_freeze_through_it (test_values_v0973.Ps2Poke.test_poke_without_a_scan_and_freeze_through_it)`
- `ERROR: test_ppc_disassembly_and_assembler (test_rpcs3_v0106.Debug.test_ppc_disassembly_and_assembler)`
- `ERROR: test_probe_lists_the_recon (test_n64_cpu_v0969.CpuRecon.test_probe_lists_the_recon)`
- `ERROR: test_probe_reports_each_step (test_rpcs3_v0106.Location.test_probe_reports_each_step)`
- `ERROR: test_probe_reports_live_edit_readiness (test_rpcs3_v0106.Debug.test_probe_reports_live_edit_readiness)`
- `ERROR: test_region_read_only_in_part_is_partial (test_scan_coverage_v0960.CoverageTest.test_region_read_only_in_part_is_partial)`
- `ERROR: test_registers_as_last_saved (test_n64_cpu_v0969.CpuRecon.test_registers_as_last_saved)`
- `ERROR: test_registers_at_a_watch_hit_and_on_demand (test_rpcs3_v0106.Debug.test_registers_at_a_watch_hit_and_on_demand)`
- `ERROR: test_saved_patch_takes_effect_now_and_off_takes_it_out (test_rpcs3_v0106.Debug.test_saved_patch_takes_effect_now_and_off_takes_it_out)`
- `ERROR: test_scan_and_edit (test_retroarch_ps1_saturn_v09556.SaturnNativeOrder.test_scan_and_edit)`
- `ERROR: test_service_disassembles_and_reads_registers (test_n64_cpu_v0969.CpuRecon.test_service_disassembles_and_reads_registers)`
- `ERROR: test_simd_matches_reference_engine (test_azahar_v090.AzaharEngineTest.test_simd_matches_reference_engine)`
- `ERROR: test_socket_name_pattern (test_rpcs3_v0106.Location.test_socket_name_pattern)`
- `ERROR: test_symbols_read_from_the_library (test_n64_cpu_v0969.CpuRecon.test_symbols_read_from_the_library)`
- `ERROR: test_the_live_cpu_not_the_idle_copy (test_n64_cpu_v0969.CpuRecon.test_the_live_cpu_not_the_idle_copy)`
- `ERROR: test_two_instruction_live_edit_saves_and_undoes_as_one (test_rpcs3_v0106.Debug.test_two_instruction_live_edit_saves_and_undoes_as_one)`
- `ERROR: test_undo_never_overwrites_code_the_game_replaced (test_rpcs3_v0106.Debug.test_undo_never_overwrites_code_the_game_replaced)`
- `ERROR: test_unknown_chip_found_by_where_osmemsize_is (test_rmg_v0966.Layouts.test_unknown_chip_found_by_where_osmemsize_is)`
- `ERROR: test_watch_reports_when_a_live_edit_is_bypassed (test_rpcs3_v0106.Debug.test_watch_reports_when_a_live_edit_is_bypassed)`
- `ERROR: test_without_the_block_table_all_compiled_code_is_searched (test_n64_jit_v0973.Live.test_without_the_block_table_all_compiled_code_is_searched)`
- `ERROR: test_without_the_core_it_says_so (test_n64_cpu_v0969.CpuRecon.test_without_the_core_it_says_so)`
- `ERROR: test_xor_finds_encoded_value_and_edit_keeps_the_key (test_pc_engine_v0103.PcEngine.test_xor_finds_encoded_value_and_edit_keeps_the_key)`
- `ERROR: test_xor_scan_keeps_the_key (test_rpcs3_v0106.Find.test_xor_scan_keeps_the_key)`
- `FAIL: test_64_bit_is_refused_clearly (test_rmg_v0966.RmgTest.test_64_bit_is_refused_clearly)`
- `FAIL: test_a_value_rewritten_with_the_same_number (test_n64_watch_v0971.Live.test_a_value_rewritten_with_the_same_number)`
- `FAIL: test_adapter_routes_auto_and_xor_only (test_pc_engine_v0103.PcEngine.test_adapter_routes_auto_and_xor_only)`
- `FAIL: test_auto_be (test_be_scan_v0106.BigEndian.test_auto_be)`
- `FAIL: test_browser_reads_across_scattered_pages_and_guarded_write (test_azahar_v090.AzaharEngineTest.test_browser_reads_across_scattered_pages_and_guarded_write)`
- `FAIL: test_cents_and_diff_between_probes (test_ps4_probe_v09515.ProbeTests.test_cents_and_diff_between_probes)`
- `FAIL: test_code_writes_use_gdb_hook (test_azahar_cheats_v091.CheatServiceTest.test_code_writes_use_gdb_hook)`
- `FAIL: test_discovery_matches_layout (test_azahar_v090.AzaharEngineTest.test_discovery_matches_layout)`
- `FAIL: test_edit_freeze_unfreeze (test_azahar_v090.AzaharEngineTest.test_edit_freeze_unfreeze)`
- `FAIL: test_edit_writes_n64_order (test_rmg_v0966.RmgTest.test_edit_writes_n64_order)`
- `FAIL: test_every_width_lands_on_the_n64_address (test_rmg_v0966.RmgTest.test_every_width_lands_on_the_n64_address)`
- `FAIL: test_every_write_with_the_value (test_n64_watch_v0971.Live.test_every_write_with_the_value)`
- `FAIL: test_exact_then_refine_with_guest_addresses (test_azahar_v090.AzaharEngineTest.test_exact_then_refine_with_guest_addresses)`
- `FAIL: test_fcram_at_an_offset_inside_the_block (test_azahar_embedded_fcram_v09547.EmbeddedFcram.test_fcram_at_an_offset_inside_the_block)`
- `FAIL: test_fcram_at_the_end_of_the_block (test_azahar_embedded_fcram_v09547.EmbeddedFcram.test_fcram_at_the_end_of_the_block)`
- `FAIL: test_fcram_at_the_start_of_the_block (test_azahar_embedded_fcram_v09547.EmbeddedFcram.test_fcram_at_the_start_of_the_block)`
- `FAIL: test_finds_live_ram_and_names_the_game (test_rmg_v0966.RmgTest.test_finds_live_ram_and_names_the_game)`
- `FAIL: test_finds_live_ram_and_names_the_game (test_rmg_v0966.SmallRam.test_finds_live_ram_and_names_the_game)`
- `FAIL: test_finds_values_by_mapping (test_ps4_probe_v09515.ProbeTests.test_finds_values_by_mapping)`
- `FAIL: test_float_be (test_be_scan_v0106.BigEndian.test_float_be)`
- `FAIL: test_float_tolerance_and_linear_heap_byte (test_azahar_v090.AzaharEngineTest.test_float_tolerance_and_linear_heap_byte)`
- `FAIL: test_gateway_cheat_with_linear_offset (test_azahar_cheats_v091.CheatServiceTest.test_gateway_cheat_with_linear_offset)`
- `FAIL: test_gateway_codes (test_azahar_v090.AzaharEngineTest.test_gateway_codes)`
- `FAIL: test_guarded_patch_reverts_when_switched_off (test_azahar_cheats_v091.CheatServiceTest.test_guarded_patch_reverts_when_switched_off)`
- `FAIL: test_header_without_the_chunk_header_size (test_azahar_embedded_fcram_v09547.NewerGlibcHeader.test_header_without_the_chunk_header_size)`
- `FAIL: test_import_and_export_with_azahar (test_azahar_cheats_v091.CheatServiceTest.test_import_and_export_with_azahar)`
- `FAIL: test_integer_types_and_rules (test_be_scan_v0106.BigEndian.test_integer_types_and_rules) (type=2)`
- `FAIL: test_integer_types_and_rules (test_be_scan_v0106.BigEndian.test_integer_types_and_rules) (type=3)`
- `FAIL: test_integer_types_and_rules (test_be_scan_v0106.BigEndian.test_integer_types_and_rules) (type=4)`
- `FAIL: test_interpreter_gives_the_exact_writer_and_registers (test_n64_watch_v0971.Live.test_interpreter_gives_the_exact_writer_and_registers)`
- `FAIL: test_interpreter_hit_that_cannot_be_verified_is_not_trusted (test_n64_watch_v0971.Live.test_interpreter_hit_that_cannot_be_verified_is_not_trusted)`
- `FAIL: test_interpreter_is_left_to_the_direct_path (test_n64_live_v0974.Live.test_interpreter_is_left_to_the_direct_path)`
- `FAIL: test_keep_holds_a_value_the_game_resets (test_rmg_v0966.RmgTest.test_keep_holds_a_value_the_game_resets)`
- `FAIL: test_launchers_and_helpers_do_not_hide_the_emulator (test_azahar_v090.AzaharEngineTest.test_launchers_and_helpers_do_not_hide_the_emulator)`
- `FAIL: test_library_all_lists_and_routes_n64_patches (test_n64_code_v0972.Live.test_library_all_lists_and_routes_n64_patches)`
- `FAIL: test_little_endian_unchanged (test_be_scan_v0106.BigEndian.test_little_endian_unchanged)`
- `FAIL: test_matches_three_single_scans (test_auto_3ds_v0102.AzaharAuto.test_matches_three_single_scans)`
- `FAIL: test_memory_budget_covers_all_saved_steps (test_undo_switch_3ds_v0101.AzaharUndo.test_memory_budget_covers_all_saved_steps)`
- `FAIL: test_memory_reads_and_writes_in_n64_byte_order (test_rmg_v0966.RmgTest.test_memory_reads_and_writes_in_n64_byte_order)`
- `FAIL: test_next_start_reads_the_remembered_place (test_rmg_v0966.Instant.test_next_start_reads_the_remembered_place)`
- `FAIL: test_other_titles_listed (test_azahar_cheats_v091.CheatServiceTest.test_other_titles_listed)`
- `FAIL: test_patch_applies_when_the_game_starts_again (test_n64_code_v0972.Live.test_patch_applies_when_the_game_starts_again)`
- `FAIL: test_patch_on_off_delete_and_after_a_restart (test_n64_live_v0974.Live.test_patch_on_off_delete_and_after_a_restart)`
- `FAIL: test_patch_preview_apply_restore (test_azahar_v090.AzaharDebuggerTest.test_patch_preview_apply_restore)`
- `FAIL: test_plain_code_cheat_reverts_from_captured_original (test_azahar_cheats_v091.CheatServiceTest.test_plain_code_cheat_reverts_from_captured_original)`
- `FAIL: test_probe_reports_each_step (test_rmg_v0966.RmgTest.test_probe_reports_each_step)`
- `FAIL: test_probe_says_nothing_was_searched (test_rmg_v0966.Instant.test_probe_says_nothing_was_searched)`
- `FAIL: test_process_identification_and_status (test_azahar_cheats_v091.CheatServiceTest.test_process_identification_and_status)`
- `FAIL: test_quiet_value_and_halfword_window (test_n64_watch_v0971.Live.test_quiet_value_and_halfword_window)`
- `FAIL: test_ram_and_rom_from_the_core_without_a_search (test_rmg_v0966.Instant.test_ram_and_rom_from_the_core_without_a_search)`
- `FAIL: test_recompiler_candidate_remains_unverified (test_n64_watch_v0971.Live.test_recompiler_candidate_remains_unverified)`
- `FAIL: test_recompiler_refuses_live_edits_and_says_why (test_n64_code_v0972.Live.test_recompiler_refuses_live_edits_and_says_why)`
- `FAIL: test_revert_skips_code_changed_by_someone_else (test_azahar_cheats_v091.CheatServiceTest.test_revert_skips_code_changed_by_someone_else)`
- `FAIL: test_runner_recovers_after_game_restart (test_azahar_cheats_v091.CheatServiceTest.test_runner_recovers_after_game_restart)`
- `FAIL: test_saved_patch_on_off_delete_and_over_the_original_only (test_n64_code_v0972.Live.test_saved_patch_on_off_delete_and_over_the_original_only)`
- `FAIL: test_saved_value_applies_and_exports (test_rmg_v0966.RmgTest.test_saved_value_applies_and_exports)`
- `FAIL: test_saving_a_live_edit_keeps_the_original (test_n64_live_v0974.Live.test_saving_a_live_edit_keeps_the_original)`
- `FAIL: test_scan_edit_freeze_and_memory_browser (test_ppsspp_v0955.PpssppTest.test_scan_edit_freeze_and_memory_browser)`
- `FAIL: test_scan_invalidated_when_emulator_restarts (test_azahar_v090.AzaharEngineTest.test_scan_invalidated_when_emulator_restarts)`
- `FAIL: test_shadps4_scans_never_go_to_memscan (test_pc_engine_v0103.PcEngine.test_shadps4_scans_never_go_to_memscan)`
- `FAIL: test_split_mappings_are_joined (test_azahar_embedded_fcram_v09547.SplitFcram.test_split_mappings_are_joined)`
- `FAIL: test_stops_by_itself_after_the_hit_budget (test_n64_watch_v0971.Live.test_stops_by_itself_after_the_hit_budget)`
- `FAIL: test_unaligned_address_from_the_library (test_n64_watch_v0971.Live.test_unaligned_address_from_the_library)`
- `FAIL: test_undo_restores_every_width (test_auto_3ds_v0102.AzaharAuto.test_undo_restores_every_width)`
- `FAIL: test_undo_steps_back_and_refines_again (test_undo_switch_3ds_v0101.AzaharUndo.test_undo_steps_back_and_refines_again)`
- `FAIL: test_unknown_increased_decreased (test_azahar_v090.AzaharEngineTest.test_unknown_increased_decreased)`
- `FAIL: test_unknown_then_changed_finds_the_frame_counter (test_rmg_v0966.RmgTest.test_unknown_then_changed_finds_the_frame_counter)`
- `FAIL: test_value_cheat_runs_in_background_and_toggles (test_azahar_cheats_v091.CheatServiceTest.test_value_cheat_runs_in_background_and_toggles)`
- `FAIL: test_value_too_big_for_a_width_is_not_wrapped (test_auto_3ds_v0102.AzaharAuto.test_value_too_big_for_a_width_is_not_wrapped)`
- `FAIL: test_xor_finds_encoded_value_and_exact_first_keeps_snapshot_small (test_auto_3ds_v0102.AzaharAuto.test_xor_finds_encoded_value_and_exact_first_keeps_snapshot_small)`
