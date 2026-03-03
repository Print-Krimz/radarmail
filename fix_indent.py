with open('app/routers/scan.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(49, 162):
    lines[i] = "    " + lines[i]

lines.insert(162, "    except Exception as e:\n        import traceback\n        from fastapi.responses import JSONResponse\n        return JSONResponse(status_code=400, content={'detail': traceback.format_exc()})\n")

with open('app/routers/scan.py', 'w', encoding='utf-8') as f:
    f.writelines(lines)
