/* Real Ring-3 calls to Win7 SP1 x64 GUI service numbers. No BTL imports.
 * Stage numbers printed on failure identify the first violated assertion. */
.intel_syntax noprefix
.text
.global _start
_start:
    sub rsp, 0x78
    mov r12, rsp
    mov rbx, 0x123456789abcdef0
    lea rsi, [rip + started]
    call print

    /* Two rectangles and their difference, including the hole. */
    mov r13d, 1
    xor r10d, r10d
    xor edx, edx
    mov r8d, 20
    mov r9d, 20
    mov eax, 0x1084                    /* NtGdiCreateRectRgn */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + region], rax
    mov r10d, 5
    mov edx, 5
    mov r8d, 15
    mov r9d, 15
    mov eax, 0x1084
    call ntcall
    test rax, rax
    jz fail
    mov [rip + hole], rax
    mov r10, [rip + region]
    mov rdx, r10
    mov r8, [rip + hole]
    mov r9d, 4                         /* RGN_DIFF, destination aliases source */
    mov eax, 0x1034
    call ntcall
    cmp eax, 3
    jne fail
    mov r10, [rip + region]
    mov edx, 7
    mov r8d, 7
    mov eax, 0x124d                    /* NtGdiPtInRegion */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + region]
    mov edx, 1
    mov r8d, 1
    mov eax, 0x124d
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + region]
    mov edx, 96
    lea r8, [rip + region_data]
    mov eax, 0x1040                    /* Four canonical bands: 32 + 4*16 */
    call ntcall
    cmp eax, 96
    jne fail
    cmp dword ptr [rip + region_data], 32
    jne fail
    cmp dword ptr [rip + region_data + 8], 4
    jne fail
    mov r10, [rip + region]
    mov edx, 96
    mov r8d, 1                         /* Invalid output pointer */
    mov eax, 0x1040
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + regions_pass]
    call print

    /* Open the display DC using its actual eight-argument native ABI. */
    mov r13d, 2
    xor r10d, r10d
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 1       /* bDisplay */
    mov qword ptr [rsp + 0x28], 0
    mov qword ptr [rsp + 0x30], 0
    mov qword ptr [rsp + 0x38], 0
    mov eax, 0x10da
    call ntcall
    test rax, rax
    jz fail
    mov [rip + dc], rax
    mov r10, rax
    mov rdx, [rip + region]
    mov r8d, 5                         /* RGN_COPY */
    mov eax, 0x102e
    call ntcall
    cmp eax, 3
    jne fail
    mov r10, [rip + region]
    mov eax, 0x1023                    /* Deleting source must preserve copied clip */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x103b                    /* SaveDC */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 2
    mov r8d, 2
    mov r9d, 4
    mov qword ptr [rsp + 0x20], 4
    mov eax, 0x1020                    /* IntersectClipRect */
    call ntcall
    cmp eax, 3
    jne fail
    mov r10, [rip + dc]
    mov edx, 1
    mov r8d, 1
    mov eax, 0x124e
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, -1
    mov eax, 0x103a                    /* RestoreDC */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 1
    mov r8d, 1
    mov eax, 0x124e
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 7
    mov r8d, 7
    mov eax, 0x124e
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + clipping_pass]
    call print

    mov r13d, 3
    mov r10, [rip + dc]
    lea rdx, [rip + transform]
    mov r8d, 4                         /* MWT_SET */
    mov eax, 0x10d6
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 0x203                     /* World to page */
    lea r8, [rip + transform_out]
    mov eax, 0x10dc
    call ntcall
    cmp eax, 1
    jne fail
    mov ecx, [rip + transform + 16]
    cmp [rip + transform_out + 16], ecx
    jne fail
    mov r10, [rip + dc]
    lea rdx, [rip + point]
    mov r8, rdx
    mov r9d, 1
    mov qword ptr [rsp + 0x20], 1       /* GdiLpToDp */
    mov eax, 0x1072
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + point], 13    /* 4*2 + 5 */
    jne fail
    cmp dword ptr [rip + point + 4], 22 /* 5*3 + 7 */
    jne fail
    mov r10, [rip + dc]
    lea rdx, [rip + point]
    mov r8, rdx
    mov r9d, 1
    mov qword ptr [rsp + 0x20], 0       /* GdiDpToLp */
    mov eax, 0x1072
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + point], 4
    jne fail
    cmp dword ptr [rip + point + 4], 5
    jne fail
    mov r10, [rip + dc]
    xor edx, edx
    mov r8d, 1                         /* MWT_IDENTITY permits NULL */
    mov eax, 0x10d6
    call ntcall
    cmp eax, 1
    jne fail
    lea rsi, [rip + transform_pass]
    call print

    mov r13d, 4
    mov r10, [rip + dc]
    mov edx, 1
    mov r8d, 1
    mov r9d, 0x00bb33aa                /* COLORREF, not framebuffer byte order */
    mov eax, 0x10af
    call ntcall
    cmp eax, 0x00bb33aa
    jne fail
    mov r10, [rip + dc]
    mov edx, 1
    mov r8d, 1
    mov eax, 0x10bf
    call ntcall
    cmp eax, 0x00bb33aa
    jne fail
    mov r10, [rip + dc]
    mov edx, 7
    mov r8d, 7
    xor r9d, r9d
    mov eax, 0x10af                    /* Clipped hole: CLR_INVALID */
    call ntcall
    cmp eax, -1
    jne fail
    lea rsi, [rip + pixels_pass]
    call print

    mov r13d, 5
    mov r10d, 0x123456
    xor edx, edx
    mov eax, 0x10b8
    call ntcall
    test rax, rax
    jz fail
    mov [rip + brush], rax
    mov r10, [rip + dc]
    mov rdx, rax
    mov eax, 0x125c
    call ntcall
    mov r10, [rip + brush]
    mov eax, 0x1023                    /* Selected object cannot be freed */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x103b
    call ntcall
    cmp eax, 1
    jne fail
    mov r10d, 0xabcdef
    xor edx, edx
    mov eax, 0x10b8
    call ntcall
    test rax, rax
    jz fail
    mov [rip + brush2], rax
    mov r10, [rip + dc]
    mov rdx, rax
    mov eax, 0x125c
    call ntcall
    cmp rax, [rip + brush]
    jne fail
    mov r10, [rip + brush]
    mov eax, 0x1023                    /* SaveDC retains the old brush */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, -1
    mov eax, 0x103a
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + brush2]
    mov eax, 0x1023                    /* RestoreDC releases replaced brush */
    call ntcall
    cmp eax, 1
    jne fail
    lea rsi, [rip + selection_pass]
    call print
    /* Closed paths survive SaveDC/RestoreDC, capture native output arrays,
     * and FillPath writes the selected brush through the saved clip. */
    mov r13d, 6
    mov r10, [rip + dc]
    mov eax, 0x1109                    /* BeginPath */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 2
    mov r8d, 2
    mov r9d, 5
    mov qword ptr [rsp + 0x20], 5
    mov eax, 0x1090                    /* Rectangle records, does not draw */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x110a                    /* EndPath */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x103b                    /* SaveDC owns a separate path */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x1120                    /* AbortPath */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, -1
    mov eax, 0x103a
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    lea rdx, [rip + path_points]
    mov r8d, 1                         /* Invalid types buffer */
    mov r9d, 4
    mov eax, 0x1227                    /* GetPath must fail before writing */
    call ntcall
    cmp eax, -1
    jne fail
    cmp dword ptr [rip + path_points], -99
    jne fail
    mov r10, [rip + dc]
    lea rdx, [rip + path_points]
    lea r8, [rip + path_types]
    mov r9d, 4
    mov eax, 0x1227
    call ntcall
    cmp eax, 4
    jne fail
    cmp dword ptr [rip + path_points], 4
    jne fail
    cmp dword ptr [rip + path_points + 4], 2
    jne fail
    cmp dword ptr [rip + path_types], 0x03020206
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x110b                    /* FillPath consumes the path */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 3
    mov r8d, 3
    mov eax, 0x10bf
    call ntcall
    cmp eax, 0x123456
    jne fail
    mov r10, [rip + dc]
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 0x1227
    call ntcall
    cmp eax, -1
    jne fail
    lea rsi, [rip + paths_pass]
    call print

    /* PolyPolygonRgn's first argument is a fill mode, not a DC handle.
     * Selector six is passed in the fifth native argument slot. */
    mov r13d, 7
    mov r10d, 1
    lea rdx, [rip + triangle]
    lea r8, [rip + triangle_count]
    mov r9d, 1
    mov qword ptr [rsp + 0x20], 6
    mov eax, 0x1048                    /* PolyPolyDraw */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + polygon], rax
    mov r10, rax
    mov edx, 4
    mov r8d, 1                         /* Integer scanline includes this pixel */
    mov eax, 0x124d
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + polygon]
    mov edx, 4
    mov r8d, 2
    mov eax, 0x124d
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + polygon]
    mov eax, 0x1023
    call ntcall
    cmp eax, 1
    jne fail
    lea rsi, [rip + polygons_pass]
    call print

    /* FLOAT is passed by DWORD bits. A failed old-limit copy happens after
     * the setter commits; a sub-unit limit fails without changing state. */
    mov r13d, 8
    mov r10, [rip + dc]
    lea rdx, [rip + limit]
    mov eax, 0x1221
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + limit], 0x41200000 /* 10.0f */
    jne fail
    mov r10, [rip + dc]
    mov edx, 0x3f000000                /* 0.5f: rejected */
    xor r8d, r8d
    mov eax, 0x10e5
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, 0x40200000                /* 2.5f */
    mov r8d, 1                         /* Unaligned, invalid old-limit output */
    mov eax, 0x10e5
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    lea rdx, [rip + limit]
    mov eax, 0x1221
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + limit], 0x40200000
    jne fail
    lea rsi, [rip + miter_pass]
    call print

    /* GetDCDword returns BOOL and copies the attribute to user memory. */
    mov r13d, 9
    mov r10, [rip + dc]
    mov edx, 5                         /* Active SaveDepth starts at one */
    lea r8, [rip + dc_attribute]
    mov eax, 0x103f
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 1
    jne fail
    mov r10, [rip + dc]
    mov eax, 0x103b
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 5
    lea r8, [rip + dc_attribute]
    mov eax, 0x103f
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 2
    jne fail
    mov r10, [rip + dc]
    mov edx, -1
    mov eax, 0x103a
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 7                         /* OpenDCW produced a display DC */
    lea r8, [rip + dc_attribute]
    mov eax, 0x103f
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 0
    jne fail
    mov r10, [rip + dc]
    mov edx, 8                         /* Mapping mode, unrelated to world XFORM */
    lea r8, [rip + dc_attribute]
    mov eax, 0x103f
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 1
    jne fail
    xor r10d, r10d                    /* Invalid DC must not overwrite output */
    mov edx, 3
    lea r8, [rip + dc_attribute]
    mov eax, 0x103f
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + dc_attribute], 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 8
    mov r8d, 1                         /* Invalid user output */
    mov eax, 0x103f
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + dc_queries_pass]
    call print
    /* Attribute exchange and both six-argument scaling services. */
    mov r13d, 10
    mov r10, [rip + dc]
    mov edx, 8
    mov r8d, 8                        /* MM_ANISOTROPIC */
    lea r9, [rip + dc_attribute]
    mov eax, 0x1068
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 2
    mov r8d, 1
    mov r9d, 3
    mov qword ptr [rsp + 0x20], 1       /* y denominator: fifth argument */
    lea rax, [rip + old_extent]
    mov [rsp + 0x28], rax              /* old SIZE: sixth argument */
    mov eax, 0x125a
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 1
    jne fail
    cmp dword ptr [rip + old_extent + 4], 1
    jne fail
    mov r10, [rip + dc]
    mov edx, 1                         /* viewport extent query */
    lea r8, [rip + old_extent]
    mov eax, 0x1073                    /* NtGdiGetDCPoint */
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 2
    jne fail
    cmp dword ptr [rip + old_extent + 4], 3
    jne fail
    mov r10, [rip + dc]
    mov edx, 4
    mov r8d, 1
    mov r9d, 5
    mov qword ptr [rsp + 0x20], 1
    mov qword ptr [rsp + 0x28], 1       /* bad output: viewport must not commit */
    mov eax, 0x125a
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, 4
    mov r8d, 1
    mov r9d, 5
    mov qword ptr [rsp + 0x20], 1
    mov qword ptr [rsp + 0x28], 1       /* bad output: window DOES commit */
    mov eax, 0x125b
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, 2                         /* window extent query */
    lea r8, [rip + old_extent]
    mov eax, 0x1073
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 4
    jne fail
    cmp dword ptr [rip + old_extent + 4], 5
    jne fail
    mov r10, [rip + dc]
    mov edx, 1                         /* viewport kept its prior extent */
    lea r8, [rip + old_extent]
    mov eax, 0x1073
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 2
    jne fail
    cmp dword ptr [rip + old_extent + 4], 3
    jne fail
    mov r10, [rip + dc]
    mov edx, 8
    mov r8d, 1                         /* restore MM_TEXT before end */
    lea r9, [rip + dc_attribute]
    mov eax, 0x1068
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + dc_attribute], 8
    jne fail
    lea rsi, [rip + mapping_pass]
    call print

    /* Bitmap logical metadata and brush origins commit before user copies. */
    mov r13d, 11
    mov r10d, 2
    mov edx, 2
    mov r8d, 1
    mov r9d, 32
    mov qword ptr [rsp + 0x20], 0
    mov eax, 0x106d                    /* NtGdiCreateBitmap, fifth argument */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + bitmap], rax
    mov r10, rax
    lea rdx, [rip + old_extent]
    mov eax, 0x10fc                    /* Logical size initially zero */
    call ntcall
    cmp eax, 1
    jne fail
    cmp qword ptr [rip + old_extent], 0
    jne fail
    mov r10, [rip + bitmap]
    mov edx, -7
    mov r8d, 9
    lea r9, [rip + old_extent]
    mov eax, 0x1117
    call ntcall
    cmp eax, 1
    jne fail
    cmp qword ptr [rip + old_extent], 0
    jne fail
    mov r10, [rip + bitmap]
    lea rdx, [rip + old_extent]
    mov eax, 0x10fc
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], -7
    jne fail
    cmp dword ptr [rip + old_extent + 4], 9
    jne fail
    mov r10, [rip + bitmap]
    mov edx, 11
    mov r8d, 12
    mov r9d, 1                         /* Invalid previous-size pointer */
    mov eax, 0x1117
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + bitmap]
    lea rdx, [rip + old_extent]
    mov eax, 0x10fc
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 11
    jne fail
    cmp dword ptr [rip + old_extent + 4], 12
    jne fail
    mov r10, [rip + bitmap]
    mov eax, 0x1023
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + bitmap]
    lea rdx, [rip + old_extent]
    mov eax, 0x10fc
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov edx, 5
    mov r8d, 6
    mov r9d, 1                         /* Brush origin must still commit */
    mov eax, 0x10ad
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    xor edx, edx
    xor r8d, r8d
    lea r9, [rip + old_extent]
    mov eax, 0x10ad
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + old_extent], 5
    jne fail
    cmp dword ptr [rip + old_extent + 4], 6
    jne fail
    lea rsi, [rip + bitmap_pass]
    call print

    /* Stock handles are stable and selected-object queries return them. */
    mov r13d, 12
    mov r10d, 7
    mov eax, 0x10d0                   /* NtGdiGetStockObject(BLACK_PEN) */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + stock_pen], rax
    mov r10, [rip + dc]
    mov edx, 0x00300000               /* GDI_OBJECT_TYPE_PEN */
    mov eax, 0x1035                   /* NtGdiGetDCObject */
    call ntcall
    cmp rax, [rip + stock_pen]
    jne fail
    mov r10, [rip + stock_pen]
    mov eax, 0x1023                   /* Stock deletion is a harmless success */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10d, 7
    mov eax, 0x10d0
    call ntcall
    cmp rax, [rip + stock_pen]
    jne fail
    xor r10d, r10d
    mov edx, 0x00300000
    mov eax, 0x1035                   /* Invalid DC cannot fabricate a handle */
    call ntcall
    test rax, rax
    jne fail
    lea rsi, [rip + stock_pass]
    call print

    /* Native palette copy uses six arguments and a writable output buffer. */
    mov r13d, 13
    lea r10, [rip + logical_palette]
    mov edx, 2
    mov eax, 0x10ac                   /* NtGdiCreatePaletteInternal */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + palette], rax
    mov r10, rax
    xor edx, edx
    mov r8d, 2
    lea r9, [rip + palette_out]
    mov qword ptr [rsp + 0x20], 2      /* GetPaletteEntries */
    mov qword ptr [rsp + 0x28], 0      /* Outbound */
    mov eax, 0x1047                   /* NtGdiDoPalette */
    call ntcall
    cmp eax, 2
    jne fail
    cmp dword ptr [rip + palette_out], 0x0000000a
    jne fail
    cmp dword ptr [rip + palette_out + 4], 0x00000014
    jne fail
    cmp dword ptr [rip + palette_out + 8], 0xdeadbeef
    jne fail
    mov r10, [rip + palette]
    mov edx, 19
    mov eax, 0x10c4                   /* Nearest index is the second red */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + palette]
    mov edx, 3
    mov eax, 0x1253                   /* NtGdiResizePalette */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + palette]
    mov edx, 2
    mov r8d, 1
    lea r9, [rip + palette_out]
    mov qword ptr [rsp + 0x20], 2
    mov qword ptr [rsp + 0x28], 0
    mov eax, 0x1047
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + palette_out], 0
    jne fail
    mov r10, [rip + dc]
    mov rdx, [rip + palette]
    xor r8d, r8d
    mov eax, 0x101d                   /* NtUserSelectPalette */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + old_palette], rax
    mov r10, [rip + dc]
    mov edx, 0x00080000
    mov eax, 0x1035
    call ntcall
    cmp rax, [rip + palette]
    jne fail
    mov r10, [rip + palette]
    mov eax, 0x1023                   /* Selected objects cannot be deleted */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + dc]
    mov rdx, [rip + old_palette]
    xor r8d, r8d
    mov eax, 0x101d
    call ntcall
    cmp rax, [rip + palette]
    jne fail
    mov r10, [rip + palette]
    mov eax, 0x1023
    call ntcall
    cmp eax, 1
    jne fail
    lea rsi, [rip + palettes_pass]
    call print

    /* Scalar and complete DEVCAPS agree without crossing the user buffer. */
    mov r13d, 14
    mov r10, [rip + dc]
    lea rdx, [rip + device_caps]
    mov eax, 0x1210                   /* NtGdiGetDeviceCapsAll */
    call ntcall
    cmp eax, 1
    jne fail
    cmp dword ptr [rip + device_caps + 144], 0xdeadbeef
    jne fail
    mov r10, [rip + dc]
    mov edx, 12                       /* BITSPIXEL */
    mov eax, 0x120f
    call ntcall
    cmp eax, 32
    jne fail
    cmp eax, [rip + device_caps + 32]
    jne fail
    mov r10, [rip + dc]
    mov edx, 88                       /* LOGPIXELSX */
    mov eax, 0x120f
    call ntcall
    cmp eax, 96
    jne fail
    cmp eax, [rip + device_caps + 68]
    jne fail
    mov r10, [rip + dc]
    mov edx, 1                        /* Invalid output pointer */
    mov eax, 0x1210
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + caps_pass]
    call print

    /* The real port driver must publish installed raw-input devices. */
    mov r13d, 15
    xor r10d, r10d
    lea rdx, [rip + raw_device_count]
    mov r8d, 16                      /* sizeof(RAWINPUTDEVICELIST) */
    mov eax, 0x12c0                  /* NtUserGetRawInputDeviceList */
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + raw_device_count], 0
    je fail
    cmp dword ptr [rip + raw_count_guard], 0xdeadbeef
    jne fail
    lea rsi, [rip + raw_devices_pass]
    call print

    mov r13d, 16
    mov r10d, 2                      /* QDC_ONLY_ACTIVE_PATHS */
    lea rdx, [rip + display_paths]
    lea r8, [rip + display_modes]
    mov eax, 0x12ac                  /* NtUserGetDisplayConfigBufferSizes */
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + display_paths], 0
    je fail
    cmp dword ptr [rip + display_modes], 0
    je fail
    cmp dword ptr [rip + display_guard], 0xdeadbeef
    jne fail
    lea rsi, [rip + display_config_pass]
    call print

    mov r13d, 17
    xor r10d, r10d                   /* flags */
    xor edx, edx                     /* no inheritance */
    mov r8d, 0x80000000              /* GENERIC_READ */
    mov eax, 0x12e7                  /* NtUserOpenInputDesktop */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + desktop], rax
    mov r10, rax
    mov eax, 0x10a6                  /* NtUserCloseDesktop */
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + desktop]
    mov eax, 0x10a6
    call ntcall
    test eax, eax                    /* stale handle is rejected */
    jne fail
    lea rsi, [rip + desktop_pass]
    call print
    lea rsi, [rip + passed]
    call print
park:
    pause
    jmp park

ntcall:
    syscall
    lea rcx, [rsp + 8]
    cmp rcx, r12
    jne fail
    mov rcx, 0x123456789abcdef0
    cmp rbx, rcx
    jne fail
    ret
print:
    movzx r10d, byte ptr [rsi]
    test r10b, r10b
    jz printed
    mov eax, 0x202
    syscall
    inc rsi
    jmp print
printed:
    ret
fail:
    mov [rip + error_status], eax
    lea rsi, [rip + failed]
    call print
    mov edi, [rip + error_status]
    call hex
    mov edi, r13d
    call hex
    jmp park
hex:
    mov r14d, 8
hex_digit:
    rol edi, 4
    mov r10d, edi
    and r10d, 15
    add r10d, 48
    cmp r10d, 57
    jbe hex_print
    add r10d, 39
hex_print:
    mov eax, 0x202
    syscall
    dec r14d
    jnz hex_digit
    mov r10d, 10
    mov eax, 0x202
    syscall
    ret
.section .data
stock_pass: .ascii "[WIN32K-GDI] stock objects passed"
    .byte 13, 10, 0
palettes_pass: .ascii "[WIN32K-GDI] palettes passed"
    .byte 13, 10, 0
caps_pass: .ascii "[WIN32K-GDI] device caps passed"
    .byte 13, 10, 0
.balign 8
error_status: .quad 0
region: .quad 0
hole: .quad 0
dc: .quad 0
brush: .quad 0
brush2: .quad 0
bitmap: .quad 0
stock_pen: .quad 0
palette: .quad 0
old_palette: .quad 0
desktop: .quad 0
raw_device_count: .long 0
raw_count_guard: .long 0xdeadbeef
display_paths: .long 0
display_modes: .long 0
display_guard: .long 0xdeadbeef
logical_palette: .short 0x300, 2
    .byte 10, 0, 0, 0, 20, 0, 0, 0
palette_out: .long 0, 0, 0xdeadbeef
device_caps: .zero 144
    .long 0xdeadbeef
polygon: .quad 0
limit: .long 0
triangle_count: .long 3
triangle: .long 1, 1, 5, 1, 1, 5
path_points: .long -99, -99, -99, -99, -99, -99, -99, -99
path_types: .long 0
dc_attribute: .long 0xdeadbeef
old_extent: .long 0, 0
point: .long 4, 5
transform: .float 2, 0, 0, 3, 5, 7
transform_out: .zero 24
region_data: .zero 96
started: .asciz "[WIN32K-GDI] started\r\n"
regions_pass: .asciz "[WIN32K-GDI] regions passed\r\n"
clipping_pass: .asciz "[WIN32K-GDI] clipping passed\r\n"
transform_pass: .asciz "[WIN32K-GDI] transforms passed\r\n"
pixels_pass: .asciz "[WIN32K-GDI] pixels passed\r\n"
selection_pass: .asciz "[WIN32K-GDI] selection passed\r\n"
paths_pass: .asciz "[WIN32K-GDI] paths passed\r\n"
polygons_pass: .asciz "[WIN32K-GDI] polygons passed\r\n"
miter_pass: .asciz "[WIN32K-GDI] miter passed\r\n"
dc_queries_pass: .asciz "[WIN32K-GDI] dc queries passed\r\n"
mapping_pass: .asciz "[WIN32K-GDI] mapping passed\r\n"
bitmap_pass: .asciz "[WIN32K-GDI] bitmap metadata passed\r\n"
raw_devices_pass: .asciz "[WIN32K-GDI] raw devices passed\r\n"
display_config_pass: .asciz "[WIN32K-GDI] display config passed\r\n"
desktop_pass: .asciz "[WIN32K-GDI] desktop handles passed\r\n"
passed: .asciz "[WIN32K-GDI] PASS\r\n"
failed: .asciz "[WIN32K-GDI] FAIL\r\n"
